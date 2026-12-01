use super::{Core, Error, MonoInstant, Phase, Times};
use gnunet_gnsrecord::{ZoneKey, ZoneKeyType};
use gnunet_wire::official::AbsoluteTime;

#[test]
#[expect(clippy::panic_in_result_fn, reason = "Check exact namespace parentage")]
fn names_share_missing_zones_below_the_nearest_inventory_anchor() -> Result<(), Error> {
    let now = Times {
        mono: MonoInstant::from_micros(1),
        absolute: AbsoluteTime::from_micros(2),
    };
    let mut core = Core::new(Default::default(), Default::default())?;
    let far = core.seed_zone("example", ZoneKey::new(ZoneKeyType::Edkey, [1; 32]))?;
    let near = core.seed_zone("Branch.EXAMPLE.", ZoneKey::new(ZoneKeyType::Edkey, [2; 32]))?;
    core.finish_inventory(now)?;

    let exact = core.add_name("direct.branch.example", now)?;
    let nested = core.add_name("host.a.b.Branch.Example.", now)?;
    assert_eq!(core.add_name("host.a.b.branch.example", now)?, nested);
    let shared = core.add_name("second.b.branch.example", now)?;
    let unowned = core.add_name("host.a.unowned", now)?;
    core.finish_input(now)?;

    let zone_of = |name| Ok::<_, Error>(core.names[core.name_index(name)?].zone);
    let anchor = core.zone_index(&near)?;
    let child = zone_of(&shared)?.ok_or(Error::NotReady)?;
    let grandchild = zone_of(&nested)?.ok_or(Error::NotReady)?;
    assert_eq!(zone_of(&exact)?, Some(anchor));
    assert!(core.zone_facts(&near)?.anchor);
    assert!(!core.zone_facts(&far)?.anchor);
    assert_eq!(core.zones[anchor].parent, None);
    assert_eq!(&*core.zones[child].name, "b.branch.example");
    assert_eq!(core.zones[child].parent, Some(anchor));
    assert_eq!(&*core.zones[grandchild].name, "a.b.branch.example");
    assert_eq!(core.zones[grandchild].parent, Some(child));
    assert_eq!(core.zones.len(), 4);
    assert!(matches!(
        core.names[core.name_index(&unowned)?].phase,
        Phase::Failed
    ));
    Ok(())
}
