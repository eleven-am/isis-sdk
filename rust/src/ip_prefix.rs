//! Network prefixes for the peer check of a gate.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::Error;

/// A network prefix such as `10.0.0.0/8` or `fd00::/8`.
///
/// Used by [`Gate::with_trusted_proxies`](crate::Gate::with_trusted_proxies). Bits of the address
/// beyond the prefix length are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    network: IpAddr,
    bits: u8,
}

impl IpPrefix {
    /// The prefix of the first `bits` bits of `address`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when `bits` exceeds the width of the address family or the
    /// address is an IPv4-mapped IPv6 address: list IPv4 prefixes as IPv4.
    pub fn new(address: IpAddr, bits: u8) -> Result<Self, Error> {
        let width = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if address.is_ipv6() && Self::is_ipv4_mapped(address) {
            return Err(Error::configuration(format!(
                "the prefix {address}/{bits} is IPv4-mapped; list IPv4 prefixes as IPv4"
            )));
        }
        if bits > width {
            return Err(Error::configuration(format!(
                "a prefix of {address} cannot be {bits} bits long"
            )));
        }
        Ok(Self {
            network: masked(address, bits),
            bits,
        })
    }

    fn is_ipv4_mapped(address: IpAddr) -> bool {
        matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
    }

    /// Whether `address` lies inside the prefix. An IPv4-mapped IPv6 address is read as its IPv4
    /// form first.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            IpAddr::V4(_) => address,
        };
        address.is_ipv4() == self.network.is_ipv4() && masked(address, self.bits) == self.network
    }
}

impl FromStr for IpPrefix {
    type Err = Error;

    /// Parses CIDR notation such as `10.0.0.0/8`.
    fn from_str(text: &str) -> Result<Self, Error> {
        let invalid = || {
            Error::configuration(format!(
                "{text:?} is not a network prefix such as 10.0.0.0/8"
            ))
        };
        let (address, bits) = text.split_once('/').ok_or_else(invalid)?;
        let address = address.parse().map_err(|_| invalid())?;
        let bits = bits.parse().map_err(|_| invalid())?;
        Self::new(address, bits).map_err(|_| invalid())
    }
}

fn masked(address: IpAddr, bits: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}
