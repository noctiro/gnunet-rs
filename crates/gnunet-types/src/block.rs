/// Official GANA block number, including unknown values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockType(pub u32);
impl BlockType {
    /// Sentinel/wildcard, not a plugin-dispatched concrete type.
    pub const ANY: Self = Self(0);
    /// FS leaf content.
    pub const FS_DBLOCK: Self = Self(1);
    /// FS tree node.
    pub const FS_IBLOCK: Self = Self(2);
    /// FS local on-demand metadata, not an installed block plugin type.
    pub const FS_ONDEMAND: Self = Self(6);
    /// Legacy HELLO, not an installed default plugin type.
    pub const LEGACY_HELLO: Self = Self(7);
    /// DHT testing value.
    pub const TEST: Self = Self(8);
    /// FS universal signed result.
    pub const FS_UBLOCK: Self = Self(9);
    /// DNS service advertisement.
    pub const DNS: Self = Self(10);
    /// GNS encrypted record block.
    pub const GNS_NAMERECORD: Self = Self(11);
    /// Key revocation proof.
    pub const REVOCATION: Self = Self(12);
    /// DHT HELLO block.
    pub const DHT_HELLO: Self = Self(13);
    /// Regex state block.
    pub const REGEX: Self = Self(22);
    /// Signed regex accepting state.
    pub const REGEX_ACCEPT: Self = Self(23);
    /// Installed active contrib generic SET test plugin type.
    pub const SET_TEST: Self = Self(24);
    /// Installed active contrib CONSENSUS wrapper plugin type.
    pub const CONSENSUS_ELEMENT: Self = Self(25);
    /// Set intersection test.
    pub const SETI_TEST: Self = Self(26);
    /// Set union test.
    pub const SETU_TEST: Self = Self(27);
}
