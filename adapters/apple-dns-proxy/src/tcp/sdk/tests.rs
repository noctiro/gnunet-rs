use super::{
    Binding, Endpoint, InterfaceSample,
    InterfaceSample::{Application, Unbound},
    Route, Selected, SiteHint, Submission, SubmissionAuthority as Authority,
    TcpInterfaceObservedAt::{AfterOpen, BeforeOpen},
    check_submission,
};
use crate::sdk::tests::{address, url};
use std::{io, net::Ipv6Addr, num::NonZeroU32};

fn route_for_remote(remote: &Endpoint, app_bound: bool) -> io::Result<Route> {
    Ok(Route::for_scope(remote.tcp_scope()?, app_bound))
}

fn peer(prefix: u16) -> Ipv6Addr {
    Ipv6Addr::new(prefix, 0, 0, 0, 0, 0, 0, 53)
}

#[test]
fn numeric_url_hosts_observe_the_same_tcp_route_without_replacing_the_url() -> io::Result<()> {
    for (text, expected) in [
        (
            c"http://[fec0::53]:53/query",
            Route::UnboundSite(SiteHint::None),
        ),
        (
            c"http://[feff::53%2529]:53/query",
            Route::UnboundSite(SiteHint::UrlZone),
        ),
        (
            c"http://[fec0::53%25gnunetNoIface]:53/query",
            Route::UnboundSite(SiteHint::UrlZone),
        ),
        (
            c"http://[fe80::53%257]:53/",
            Route::UnboundLinkLocal(NonZeroU32::new(7).ok_or(io::ErrorKind::InvalidData)?),
        ),
        (c"https://example.invalid/dns-query", Route::System),
        (
            c"http://[fec0::53]/query?value=%00",
            Route::UnboundSite(SiteHint::None),
        ),
    ] {
        let remote = url(text)?;
        assert_eq!(route_for_remote(&remote, false)?, expected);
        assert_eq!(
            remote.socket_addr().map_err(|error| error.kind()),
            Err(io::ErrorKind::Unsupported)
        );
    }
    assert_eq!(
        route_for_remote(&url(c"http://[fec0::53%2529]/")?, true)?,
        Route::ApplicationSite
    );
    assert_eq!(
        route_for_remote(&url(c"http://[fec0::53%25gnunetNoIface]/")?, true)?,
        Route::ApplicationSite
    );
    for text in [
        c"http://[ff02::53]/",
        c"http://239.1.2.3/",
        c"http://[fe80::53]/",
        c"http://[fe80::53%25gnunetNoIface]/",
        c"http://[2001:db8::53%25gnunetNoIface]/",
        c"http://[fec0::53%254294967296]/",
        c"http://[fec0::53%25lo0%00bad]/",
        c"http://[fec0::53%00%25lo0]/",
    ] {
        assert!(route_for_remote(&url(text)?, false).is_err());
    }
    Ok(())
}

#[test]
fn every_unbound_site_peer_carries_the_original_interface_and_scope() -> io::Result<()> {
    for prefix in [0xfec0, 0xfeff] {
        for zone in [0, 29] {
            let remote = address(peer(prefix), zone)?;
            let hint = NonZeroU32::new(zone).map_or(SiteHint::None, SiteHint::Address);
            let route = route_for_remote(&remote, false)?;
            for original in [Some(13), None] {
                assert_eq!(
                    route.select(original, |index| *index)?,
                    Selected::Site(hint, original)
                );
            }
            assert_eq!(
                remote.socket_addr()?,
                std::net::SocketAddrV6::new(peer(prefix), 53, 0, zone).into()
            );
        }
    }
    Ok(())
}

#[test]
fn app_binding_takes_precedence_over_the_site_route_hint() -> io::Result<()> {
    let remote = address(peer(0xfec0), 29)?;
    let route = route_for_remote(&remote, true)?;
    assert_eq!(
        route.select(Some(7), |index| *index)?,
        Selected::Application(7)
    );
    assert_eq!(
        route.select(None, |index: &u32| *index)?,
        Selected::AwaitingApplicationInterface
    );
    assert_eq!(
        route.select(Some(0), |index| *index).map_err(|e| e.kind()),
        Err(io::ErrorKind::InvalidData)
    );
    assert_eq!(
        remote.socket_addr()?,
        std::net::SocketAddrV6::new(peer(0xfec0), 53, 0, 29).into()
    );
    Ok(())
}

#[test]
fn original_binding_survives_open_and_keeps_its_first_observation() -> io::Result<()> {
    let first = (7, "original native object");
    let same = |a: &(u32, &str), b: &(u32, &str)| a.0 == b.0;
    for after in [None, Some((7, "same interface sampled again"))] {
        let mut binding = Binding::Unbound(Ok(None));
        binding.observe(Application(Some(first)), BeforeOpen, same);
        binding.observe(Application(after), AfterOpen, same);
        assert!(binding.application_bound());
        assert_eq!(
            binding.original()?.map(|entry| (entry.interface, entry.at)),
            Some((first, BeforeOpen))
        );
    }
    let mut binding = Binding::Unbound(Ok(None));
    binding.observe(Application(Some(first)), BeforeOpen, same);
    binding.observe(Unbound(Some((8, "unbound observation"))), AfterOpen, same);
    assert_eq!(
        binding.original()?.map(|entry| entry.interface),
        Some(first)
    );
    binding.observe(
        Application(Some((8, "conflicting binding"))),
        AfterOpen,
        same,
    );
    assert!(binding.original().is_err());
    Ok(())
}

#[test]
fn late_application_binding_supersedes_only_unbound_observations() -> io::Result<()> {
    for conflicting in [false, true] {
        for reported in [None, Some(7)] {
            let mut binding = Binding::Unbound(Ok(None));
            binding.observe(Unbound(Some(29)), BeforeOpen, u32::eq);
            if conflicting {
                binding.observe(Unbound(Some(13)), BeforeOpen, u32::eq);
                assert!(binding.original().is_err());
            }
            binding.observe(Application(reported), AfterOpen, u32::eq);
            assert!(binding.application_bound());
            assert_eq!(
                binding.original()?.map(|entry| (entry.interface, entry.at)),
                reported.map(|index| (index, AfterOpen))
            );
        }
    }

    Ok(())
}

#[test]
fn application_binding_seen_in_open_callback_outlives_sdk_observation() -> io::Result<()> {
    let remote = address(peer(0xfec0), 29)?;
    let mut binding = Binding::Unbound(Ok(None));
    binding.observe(Unbound(Some(29)), BeforeOpen, u32::eq);
    binding.observe(Application(Some(7)), AfterOpen, u32::eq);
    binding.observe(Application(None), AfterOpen, u32::eq);

    let route = route_for_remote(&remote, binding.application_bound())?;
    let selected = route.select(binding.original()?, |entry| entry.interface)?;
    let Selected::Application(original) = selected else {
        return Err(io::Error::other(
            "lost the application's original site binding",
        ));
    };
    assert_eq!((original.interface, original.at), (7, AfterOpen));
    Ok(())
}

#[test]
fn late_site_binding_uses_only_the_confirmed_interface() -> io::Result<()> {
    let remote = address(peer(0xfec0), 29)?;
    for (confirmed, second, expected) in [
        (true, Some(7), Some(7)),
        (true, None, None),
        (false, Some(7), None),
    ] {
        // The first interface was read as the flag changed; even if present
        // it cannot stand in for the application's original binding.
        let mut flags_read = 0;
        let mut interfaces_read = 0;
        let sample = InterfaceSample::read(
            true,
            || {
                let value = [false, true, confirmed][flags_read];
                flags_read += 1;
                value
            },
            || {
                let value = [Some(29), second][interfaces_read];
                interfaces_read += 1;
                value
            },
        );
        assert_eq!((flags_read, interfaces_read), (3, 2));
        let mut binding = Binding::Unbound(Ok(None));
        binding.observe(Unbound(Some(29)), BeforeOpen, u32::eq);
        binding.observe(sample, AfterOpen, u32::eq);
        let route = route_for_remote(&remote, binding.application_bound())?;
        let selected = route.select(binding.original()?, |entry| entry.interface);
        match expected {
            Some(index) => {
                assert!(
                    matches!(selected?, Selected::Application(entry) if entry.interface == index)
                )
            }
            None => {
                assert!(matches!(selected?, Selected::AwaitingApplicationInterface));
                // An unbound read during the wait cannot fill the app binding.
                binding.observe(Unbound(Some(29)), AfterOpen, u32::eq);
                assert!(matches!(
                    route.select(binding.original()?, |entry| entry.interface)?,
                    Selected::AwaitingApplicationInterface
                ));
                binding.observe(Application(Some(7)), AfterOpen, u32::eq);
                assert!(matches!(
                    route.select(binding.original()?, |entry| entry.interface)?,
                    Selected::Application(entry) if entry.interface == 7
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn a_late_binding_reselects_the_route_only_if_the_provider_did_not_write() -> io::Result<()> {
    let remote = address(peer(0xfec0), 29)?;
    let matches_prepared = |index: &u32| *index == 29;
    for observed in [Some(29), Some(7), None] {
        let Submission::Reselect(authority) =
            check_submission(Authority::Observed, Application(observed), matches_prepared)?
        else {
            return Err(io::Error::other(
                "late binding must discard the unstarted route",
            ));
        };
        let mut binding = Binding::Unbound(Ok(None));
        binding.observe(Unbound(Some(29)), BeforeOpen, u32::eq);
        binding.observe(Application(authority), AfterOpen, u32::eq);
        let route = route_for_remote(&remote, binding.application_bound())?;
        match observed {
            Some(index) => assert!(matches!(
                route.select(binding.original()?, |entry| entry.interface)?,
                Selected::Application(entry) if (entry.interface, entry.at) == (index, AfterOpen)
            )),
            None => assert!(matches!(
                route.select(binding.original()?, |entry| entry.interface)?,
                Selected::AwaitingApplicationInterface
            )),
        }
        assert!(
            check_submission(
                Authority::Installed,
                Application(observed),
                matches_prepared
            )
            .is_err()
        );
    }
    assert!(check_submission(Authority::Installed, Unbound(None), matches_prepared).is_err());
    assert_eq!(
        check_submission(Authority::Installed, Unbound(Some(29)), matches_prepared)?,
        Submission::Keep
    );

    for sample in [Unbound(Some(7)), Application(None), Application(Some(29))] {
        assert_eq!(
            check_submission(Authority::Application, sample, matches_prepared)?,
            Submission::Keep
        );
    }
    assert!(
        check_submission(
            Authority::Application,
            Application(Some(7)),
            matches_prepared
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn ordinary_and_link_local_routes_keep_their_binding_rules() -> io::Result<()> {
    let global = address(peer(0x2001), 0)?;
    let unbound = route_for_remote(&global, false)?;
    assert_eq!(unbound.select(Some(3), |index| *index)?, Selected::System);
    assert_eq!(route_for_remote(&global, true)?, Route::Application(None));
    assert_eq!(
        route_for_remote(&global, true)?.select(None, |index: &u32| *index)?,
        Selected::AwaitingApplicationInterface,
    );

    let link = address(peer(0xfe80), 7)?;
    let ambiguous = address(peer(0xfe80), 0)?;
    for app_bound in [false, true] {
        let route = route_for_remote(&link, app_bound)?;
        assert_eq!(
            route.select(Some(7), |index| *index)?,
            if app_bound {
                Selected::Application(7)
            } else {
                Selected::UnboundLinkLocal(7)
            }
        );
        assert_eq!(
            route.select(Some(8), |index| *index).map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidData)
        );
        let missing = route.select(None, |index: &u32| *index);
        if app_bound {
            assert_eq!(missing?, Selected::AwaitingApplicationInterface);
        } else {
            assert_eq!(
                missing.map_err(|error| error.kind()),
                Err(io::ErrorKind::Unsupported)
            );
        }
        assert!(route_for_remote(&ambiguous, app_bound).is_err());
    }
    Ok(())
}

#[test]
fn system_and_link_local_candidates_yield_to_a_binding_before_submission() -> io::Result<()> {
    for (scope, remote, initial) in [
        (Authority::System, address(peer(0x2001), 0)?, None),
        (Authority::Observed, address(peer(0xfe80), 7)?, Some(7)),
    ] {
        let route = route_for_remote(&remote, false)?;
        let expected = initial.map_or(Selected::System, Selected::UnboundLinkLocal);
        assert_eq!(route.select(initial, |index| *index)?, expected);

        let Submission::Reselect(late) = check_submission(scope, Application(None), |_| false)?
        else {
            return Err(io::Error::other(
                "unbound candidate could have been submitted",
            ));
        };
        let mut binding = Binding::Unbound(Ok(None));
        binding.observe(Unbound(initial), BeforeOpen, u32::eq);
        binding.observe(Application(late), AfterOpen, u32::eq);
        binding.observe(Unbound(initial), AfterOpen, u32::eq);
        let bound = route_for_remote(&remote, binding.application_bound())?;
        assert!(matches!(
            bound.select(binding.original()?, |sample| sample.interface)?,
            Selected::AwaitingApplicationInterface
        ));
        binding.observe(Application(Some(7)), AfterOpen, u32::eq);
        assert!(matches!(
            bound.select(binding.original()?, |sample| sample.interface)?,
            Selected::Application(sample) if sample.interface == 7
        ));
    }
    Ok(())
}
