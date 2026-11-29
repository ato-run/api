import assert from "node:assert/strict";
import test from "node:test";
import {
  fixedTcpReachability,
  requireReachableBindAddresses,
} from "./bind-reachability.mjs";

// The API container of the distribution: loopback and the internal network.
const container = {
  lo: [{ address: "127.0.0.1", family: "IPv4", internal: true, cidr: "127.0.0.1/8" }],
  eth0: [
    { address: "172.18.0.3", family: "IPv4", internal: false, cidr: "172.18.0.3/16" },
    { address: "fe80::1", family: "IPv6", internal: false, cidr: "fe80::1/64" },
  ],
};
const listener = (bind_ip) => [{ port_id: "smtp", bind_ip, port: 25 }];

test("a fixed listener must be inside a network the validator is attached to", () => {
  const derived = fixedTcpReachability({}, container);
  assert.deepEqual(derived.allowed, ["172.18.0.3/16"]);
  // The guest side of the control bridge.
  requireReachableBindAddresses(listener("172.18.0.1"), derived);
  for (const unreachable of [
    "127.0.0.1", // this namespace's loopback, not the Runner's
    "172.17.0.1", // another bridge: no route from an internal network
    "192.168.1.20", // the guest's LAN address
    "172.19.0.1",
    "172.18.0.0",
    "172.18.255.255",
  ])
    assert.throws(
      () => requireReachableBindAddresses(listener(unreachable), derived),
      /cannot be reached by the validator.*172\.18\.0\.3\/16/s,
      unreachable,
    );
  // One unreachable listener refuses the whole policy.
  assert.throws(() =>
    requireReachableBindAddresses(
      [...listener("172.18.0.1"), ...listener("10.0.0.1")],
      derived,
    ),
  );
});

test("without a usable network a fixed listener is refused, an egress-only policy is not", () => {
  const none = fixedTcpReachability({}, { lo: container.lo });
  assert.deepEqual(none.allowed, []);
  assert.throws(
    () => requireReachableBindAddresses(listener("172.18.0.1"), none),
    /ATO_FIXED_TCP_BIND_ADDRESSES/,
  );
  requireReachableBindAddresses([], none);
});

test("the host operator's list replaces the derived networks", () => {
  const listed = fixedTcpReachability(
    { ATO_FIXED_TCP_BIND_ADDRESSES: "192.168.1.20, 10.0.0.7" },
    container,
  );
  requireReachableBindAddresses(listener("192.168.1.20"), listed);
  requireReachableBindAddresses(listener("10.0.0.7"), listed);
  assert.throws(() =>
    requireReachableBindAddresses(listener("172.18.0.1"), listed),
  );
  for (const invalid of ["192.168.1.0/24", "0.0.0.0", "host.example", "10.0.0.7,"])
    assert.throws(
      () => fixedTcpReachability({ ATO_FIXED_TCP_BIND_ADDRESSES: invalid }, container),
      /comma-separated list of IPv4 addresses/,
      invalid,
    );
  // An empty value is the same as no setting.
  assert.deepEqual(
    fixedTcpReachability({ ATO_FIXED_TCP_BIND_ADDRESSES: " " }, container).allowed,
    ["172.18.0.3/16"],
  );
});
