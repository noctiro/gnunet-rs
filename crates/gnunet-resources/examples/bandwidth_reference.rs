//! Standalone comparison client. Only links Rust code; no C or FFI.
use gnunet_resources::BandwidthTracker;
use gnunet_types::{Bandwidth as Rate, Bytes, Duration, MonoInstant as At};
use std::io::{self, Write};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn tracker_cases(out: &mut impl Write, rate: u32, carry: u32) -> Result<()> {
    let start = At(0);
    let mut t = BandwidthTracker::new(Rate::from_bytes_per_second(rate), carry, start);
    writeln!(out, "begin {rate} {carry}")?;
    writeln!(out, "charge {}", u8::from(t.consume(start, 12)?))?;
    writeln!(out, "refund {}", u8::from(t.consume(start, -2)?))?;
    writeln!(out, "charge {}", u8::from(t.consume(start, 0)?))?;
    writeln!(out, "available {}", t.available(start)?)?;
    writeln!(out, "delay {}", t.delay_for(start, Bytes(4))?.as_micros())?;
    writeln!(out, "available {}", t.available(At(1_000_000))?)?;
    t.update_quota(At(3_000_000), Rate::from_bytes_per_second(10))?;
    writeln!(out, "available {}", t.available(At(3_000_000))?)?;
    let late = At(10_003_000_000);
    writeln!(out, "charge {}", u8::from(t.consume(late, 70_000)?))?;
    writeln!(out, "available {}", t.available(late)?)?;
    writeln!(out, "refund {}", u8::from(t.consume(late, -70_000)?))?;
    writeln!(out, "charge {}", u8::from(t.consume(late, 70_000)?))?;
    writeln!(out, "available {}", t.available(late)?)?;
    let end = At(20_003_000_000);
    writeln!(out, "available {}", t.available(end)?)?;
    writeln!(
        out,
        "delay {}",
        t.delay_for(end, Bytes(99_999))?.as_micros()
    )?;
    t.update_quota(end, Rate::ZERO)?;
    writeln!(out, "available {}", t.available(end)?)?;
    writeln!(out, "delay {}", t.delay_for(end, Bytes(0))?.as_micros())?;
    t.stop_excess();
    Ok(())
}

fn scheduled_notices(out: &mut impl Write) -> Result<()> {
    let mut t = BandwidthTracker::new(Rate::from_bytes_per_second(100_000), 0, At(0));
    let mut count = 0_u32;
    for stage in 0..6 {
        let now = At(stage * 10_000);
        count += u32::from(t.take_excess(now)?);
        writeln!(out, "notices {stage} {count}")?;
        match stage {
            0 => {
                t.watch_excess(now)?;
                t.consume(now, 2_000_000)?;
            }
            1 => t.update_quota(now, Rate::from_bytes_per_second(20_000_000))?,
            2 => {
                t.available(now)?;
            }
            3 => {
                t.consume(now, 0)?;
            }
            4 => {
                t.consume(now, 0)?;
                t.stop_excess();
                t.update_quota(now, Rate::from_bytes_per_second(100_000))?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let rates = [0, 1, 3, 10, 255, 65_536, 1_000_000, u32::MAX];
    for x in rates {
        let a = Rate::from_bytes_per_second(x);
        for y in rates {
            let b = Rate::from_bytes_per_second(y);
            writeln!(
                out,
                "rates {x} {y} {} {} {}",
                a.min(b).bytes_per_second(),
                a.max(b).bytes_per_second(),
                a.wrapping_add(b).bytes_per_second()
            )?;
        }
        for t in [0, 1, 499_999, 500_000, 1_000_000, 1_234_567, 1_000_000_000] {
            writeln!(out, "credit {x} {t} {}", a.available_for(Duration(t))?.0)?;
        }
        for s in [0, 1, 2, 1_024, 1_000_000] {
            writeln!(out, "wait {x} {s} {}", a.delay_for(Bytes(s))?.as_micros())?;
        }
    }
    for q in [0, 1, 3, 10, 20] {
        for carry in [0, 1, 8_000, 30_000] {
            tracker_cases(&mut out, q, carry)?;
        }
    }
    scheduled_notices(&mut out)?;
    out.flush()?;
    Ok(())
}
