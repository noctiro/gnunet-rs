//! Facade feature roles and their owning production adapters.

use super::{CheckResult, Declarations, FACADE, ProductionBoundary, Purpose};

enum Wiring {
    /// One facade host, optionally alongside a public portable codec.
    Direct(&'static [&'static str]),
    /// One primary host composed with explicitly shared client support.
    Composed {
        selection: &'static [&'static str],
        support: &'static [&'static str],
    },
}

pub(super) struct Profile {
    pub(super) name: &'static str,
    host: &'static str,
    purpose: Purpose,
    wiring: Wiring,
    /// Server capabilities banned from every public client, including orchestrators.
    pub(super) server_only: &'static [&'static str],
    requires: &'static [&'static str],
    excludes: &'static [&'static str],
}

impl Profile {
    const fn client(
        name: &'static str,
        host: &'static str,
        server_only: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            host,
            purpose: Purpose::Client,
            wiring: Wiring::Direct(&[]),
            server_only,
            requires: &[],
            excludes: &[],
        }
    }

    const fn compact(mut self) -> Self {
        self.purpose = Purpose::CompactClient;
        self
    }

    const fn orchestrator(mut self) -> Self {
        self.purpose = Purpose::Orchestrator;
        self
    }

    const fn portable(mut self, selection: &'static [&'static str]) -> Self {
        self.wiring = Wiring::Direct(selection);
        self
    }

    const fn composed(
        mut self,
        selection: &'static [&'static str],
        support: &'static [&'static str],
    ) -> Self {
        self.wiring = Wiring::Composed { selection, support };
        self
    }

    const fn requires(mut self, capabilities: &'static [&'static str]) -> Self {
        self.requires = capabilities;
        self
    }

    const fn excludes(mut self, capabilities: &'static [&'static str]) -> Self {
        self.excludes = capabilities;
        self
    }

    pub(super) const fn boundary(&self) -> ProductionBoundary {
        ProductionBoundary::new(FACADE, self.requires, self.excludes)
            .with_features(self.name)
            .facade(self.purpose, Some(self.host))
    }

    pub(super) fn validate_wiring(&self, declarations: &Declarations<'_>) -> CheckResult<()> {
        let direct_host = format!("dep:{}", self.host);
        let (selection, support) = match self.wiring {
            Wiring::Direct(portable) => (
                ["std", direct_host.as_str()]
                    .into_iter()
                    .chain(portable.iter().copied())
                    .collect(),
                &[][..],
            ),
            Wiring::Composed { selection, support } => {
                (selection.iter().copied().collect(), support)
            }
        };
        declarations.validate_selection(self.name, &selection)?;
        declarations.validate_hosts(
            self.name,
            std::iter::once(self.host).chain(support.iter().copied()),
        )
    }
}

const CLIENT: &str = "gnunet-client-host";
const PILS_CLIENT: Profile = Profile::client(
    "official-pils-client",
    "gnunet-pils-host",
    &["gnunet-pils-host/service"],
)
.composed(
    &[
        "dep:gnunet-pils-host",
        "official-client",
        "gnunet-pils-host/client",
    ],
    &[CLIENT],
)
.requires(&["gnunet-pils-host/client"]);

pub(super) const PROFILES: &[Profile] = &[
    Profile::client("official-client", CLIENT, &[]).excludes(&["gnunet-resolver-broker"]),
    Profile::client(
        "official-statistics",
        "gnunet-statistics-host",
        &["gnunet-statistics-host/server"],
    )
    .composed(
        &["official-client", "dep:gnunet-statistics-host"],
        &[CLIENT],
    )
    .excludes(&["gnunet-resolver-broker"]),
    Profile::client(
        "official-resolver-broker",
        "gnunet-resolver-broker",
        &["gnunet-resolver-host"],
    )
    .composed(
        &["official-client", "dep:gnunet-resolver-broker"],
        &[CLIENT],
    )
    .requires(&[CLIENT]),
    Profile::client(
        "official-core-client",
        "gnunet-core-client-host",
        &["gnunet-core-host"],
    ),
    Profile::client(
        "official-dht-client",
        "gnunet-dht-client-host",
        &["gnunet-dht-service-host"],
    )
    .excludes(&[
        "gnunet-hello",
        "gnunet-eddsa",
        "gnunet-block",
        "gnunet-crypto",
    ]),
    Profile::client(
        "official-dht-hello-offer",
        "gnunet-dht-client-host",
        &["gnunet-dht-service-host"],
    )
    .composed(
        &["official-dht-client", "gnunet-dht-client-host/hello-offer"],
        &[],
    )
    .requires(&["gnunet-hello/alloc"])
    .excludes(&["gnunet-block", "gnunet-crypto"]),
    Profile::client(
        "official-transport-observation",
        "gnunet-transport-application-host",
        &[
            "gnunet-transport-ipc-host",
            "gnunet-transport-service-host",
            "gnunet-transport-peerstore-runtime",
        ],
    ),
    Profile::client(
        "official-nse-client",
        "gnunet-nse-client-host",
        &["gnunet-nse-host"],
    )
    .excludes(&["gnunet-nse"]),
    Profile::client(
        "official-rps-client",
        "gnunet-rps-client-host",
        &["gnunet-rps-host"],
    ),
    Profile::client(
        "official-abd-client",
        "gnunet-abd-client-host",
        &["gnunet-abd-host"],
    ),
    Profile::client(
        "official-conversation-client",
        "gnunet-conversation-client-host",
        &["gnunet-conversation-host", "gnunet-conversation-audio-host"],
    ),
    Profile::client(
        "official-secretsharing-client",
        "gnunet-secretsharing-client-host",
        &[
            "gnunet-secretsharing-host",
            "gnunet-secretsharing-decrypt-host",
            "gnunet-secretsharing-keygen-host",
        ],
    )
    .compact(),
    Profile::client(
        "official-consensus-client",
        "gnunet-consensus-client-host",
        &["gnunet-consensus-host"],
    )
    .compact(),
    Profile::client(
        "official-vpn-client",
        "gnunet-vpn-client-host",
        &["gnunet-vpn-host", "gnunet-exit-host"],
    ),
    Profile::client(
        "official-nat-client",
        "gnunet-nat-client-host",
        &[
            "gnunet-nat-host/program",
            "gnunet-nat-host/service",
            "gnunet-nat-host/reversal",
            "gnunet-nat-host/providers",
        ],
    )
    .excludes(&["gnunet-nat-host"]),
    Profile::client("official-nat-burst", "gnunet-nat-burst-host", &[]),
    Profile::client(
        "official-nat-test",
        "gnunet-nat-test-host",
        &[
            "gnunet-nat-test-host/monitor-command",
            "gnunet-nat-test-host/auto-command",
        ],
    )
    .excludes(&["gnunet-nat-host"]),
    Profile::client(
        "official-dns-client",
        "gnunet-dns-client-host",
        &["gnunet-dns-service-host"],
    ),
    Profile::client("official-testbed", "gnunet-testbed-host", &[])
        .orchestrator()
        .requires(&["tokio/process"]),
    Profile::client("official-did-client", "gnunet-did-host", &[]),
    Profile::client(
        "official-messenger-client",
        "gnunet-messenger-client-host",
        &["gnunet-messenger-service-host"],
    ),
    Profile::client(
        "official-reclaim-client",
        "gnunet-reclaim-client-host",
        &["gnunet-reclaim-host"],
    ),
    Profile::client(
        "official-namestore-client",
        "gnunet-namestore-client-host",
        &["gnunet-namestore-host", "gnunet-namestore-storage"],
    ),
    Profile::client(
        "official-regex-client",
        "gnunet-regex-client-host",
        &["gnunet-regex-server-host", "gnunet-regex-program-host"],
    ),
    Profile::client(
        "official-namecache-client",
        "gnunet-namecache-client-host",
        &["gnunet-namecache-host"],
    ),
    Profile::client(
        "official-identity-client",
        "gnunet-identity-client-host",
        &["gnunet-identity-host"],
    ),
    Profile::client(
        "official-revocation-client",
        "gnunet-revocation-client-host",
        &["gnunet-revocation-host"],
    ),
    Profile::client(
        "official-scalarproduct-client",
        "gnunet-scalarproduct-client-host",
        &["gnunet-scalarproduct-host"],
    )
    .compact(),
    Profile::client(
        "official-set-client",
        "gnunet-set-client-host",
        &["gnunet-set-host"],
    )
    .compact(),
    Profile::client(
        "official-setu-client",
        "gnunet-setu-client-host",
        &["gnunet-setu-host"],
    )
    .compact(),
    Profile::client(
        "official-seti-client",
        "gnunet-seti-client-host",
        &["gnunet-seti-host"],
    )
    .compact(),
    Profile::client(
        "official-peerstore-client",
        "gnunet-peerstore-client-host",
        &[
            "gnunet-peerstore-host/service",
            "gnunet-peerstore-host/bootstrap",
        ],
    ),
    Profile::client(
        "official-gns-client",
        "gnunet-gns-client-host",
        &["gnunet-gns-service-host"],
    )
    .portable(&["gns-client"]),
    Profile::client(
        "official-cadet-client",
        "gnunet-cadet-host",
        &[
            "gnunet-cadet/service",
            "gnunet-cadet-host/service",
            "gnunet-cadet-host/peer-engine",
        ],
    )
    .excludes(&[
        "gnunet-core-client-host",
        "gnunet-pils-host",
        "gnunet-session-crypto",
    ]),
    Profile::client(
        "official-fs-client",
        "gnunet-fs-host",
        &["gnunet-fs-host/server"],
    )
    .composed(
        &["official-fs", "official-client", "gnunet-fs-host/service"],
        &[CLIENT],
    )
    .requires(&["gnunet-fs-host/service", "gnunet-fs/walk-storage"])
    .excludes(&[
        "gnunet-extractor-host",
        "gnunet-fs-host/extraction",
        "gnunet-fs-host/network",
        "gnunet-fs-host/auto-share",
    ]),
    Profile::client("official-fs-network", "gnunet-fs-host", &[])
        .composed(
            &[
                "official-fs-client",
                "official-datastore",
                "gnunet-fs-host/network",
            ],
            &[CLIENT, "gnunet-datastore-host"],
        )
        .requires(&[
            "gnunet-fs-host/network",
            "gnunet-fs-host/service",
            "gnunet-datastore-host/client",
        ])
        .excludes(&[
            "gnunet-fs-host/extraction",
            "gnunet-fs-host/auto-share",
            "gnunet-extractor-host",
            "gnunet-datastore-host/backend",
        ]),
    Profile::client("official-fs-auto-share", "gnunet-fs-host", &[])
        .composed(
            &["official-fs-network", "gnunet-fs-host/auto-share"],
            &[CLIENT, "gnunet-datastore-host"],
        )
        .requires(&[
            "gnunet-fs-host/auto-share",
            "gnunet-fs-host/network",
            "gnunet-fs-host/extraction",
        ])
        .excludes(&["gnunet-datastore-host/backend"]),
    Profile::client(
        "official-datastore",
        "gnunet-datastore-host",
        &["gnunet-datastore-host/server"],
    )
    .composed(
        &[
            "std",
            "dep:gnunet-datastore-host",
            "gnunet-datastore-host/client",
        ],
        &[],
    )
    .requires(&["gnunet-datastore-host/client"])
    .excludes(&["gnunet-datastore-host/backend"]),
    PILS_CLIENT,
    Profile::client("official-pils-local-key", "gnunet-pils-host", &[]).composed(
        &["official-pils-client", "gnunet-pils-host/local-key"],
        &[CLIENT],
    ),
];
