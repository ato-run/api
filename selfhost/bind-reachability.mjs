import { isIPv4 } from "node:net";
import { networkInterfaces } from "node:os";

export const BIND_ADDRESSES_SETTING = "ATO_FIXED_TCP_BIND_ADDRESSES";

const number = (ip) =>
  ip.split(".").reduce((value, part) => value * 256 + Number(part), 0);

// Which fixed TCP addresses the validator can observe.
//
// The validator probes every fixed listener (its TLS observations) from the
// Coordinator's network namespace: the distribution runs it with
// `network_mode: service:api`, on a network that is `internal`, so it has no
// route beyond the subnets its own interfaces are attached to. This command
// runs in a container of that same service. An address outside those subnets
// can therefore never be observed, and a loopback address is this namespace's
// own, not the Runner's.
//
// A deployment whose validator reaches Runners differently states the
// addresses instead: ATO_FIXED_TCP_BIND_ADDRESSES is then the whole answer.
export function fixedTcpReachability(
  env = process.env,
  interfaces = networkInterfaces(),
) {
  const listed = env[BIND_ADDRESSES_SETTING];
  if (listed !== undefined && listed.trim() !== "") {
    const addresses = listed.split(",").map((item) => item.trim());
    if (!addresses.every((ip) => isIPv4(ip) && ip !== "0.0.0.0"))
      throw new Error(
        `${BIND_ADDRESSES_SETTING} must be a comma-separated list of IPv4 addresses`,
      );
    return {
      source: BIND_ADDRESSES_SETTING,
      allowed: addresses,
      reaches: (ip) => addresses.includes(ip),
    };
  }
  const subnets = Object.values(interfaces)
    .flat()
    .filter((item) => item && item.family === "IPv4" && !item.internal)
    .map((item) => {
      const bits = Number(item.cidr?.split("/")[1]);
      if (!isIPv4(item.address) || !Number.isInteger(bits) || bits < 1 || bits > 30)
        return null;
      const size = 2 ** (32 - bits);
      const network = Math.floor(number(item.address) / size) * size;
      return { cidr: item.cidr, network, size };
    })
    .filter(Boolean);
  return {
    source: "the Coordinator's networks",
    allowed: subnets.map((subnet) => subnet.cidr),
    // The network and broadcast addresses are not hosts.
    reaches: (ip) =>
      subnets.some(
        ({ network, size }) =>
          number(ip) > network && number(ip) < network + size - 1,
      ),
  };
}

// Refuse, at configuration time, a listener no TLS observation could reach.
export function requireReachableBindAddresses(listeners, reachability) {
  if (!listeners.length) return;
  const { source, allowed, reaches } = reachability ?? fixedTcpReachability();
  for (const { bind_ip } of listeners) {
    if (reaches(bind_ip)) continue;
    throw new Error(
      `fixed_tcp bind_ip ${bind_ip} cannot be reached by the validator. ` +
        (allowed.length
          ? `Allowed by ${source}: ${allowed.join(", ")}. `
          : "This process has no network the validator could use. ") +
        `Use an address on the Runner host inside those networks, or list the reachable addresses in ${BIND_ADDRESSES_SETTING}.`,
    );
  }
}
