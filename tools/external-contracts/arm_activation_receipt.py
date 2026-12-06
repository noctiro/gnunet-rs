#!/usr/bin/env python3
"""Export a frozen Linux ARM on-demand comparison as reviewed release evidence."""

import arm_lifecycle_receipt as lifecycle
import arm_activation_evidence as activation


def profile_inputs():
    return lifecycle.profile_inputs(activation)


if __name__ == "__main__":
    try:
        lifecycle.main(activation, __doc__, statistics_directions=activation.ACTORS, record_prefix="arm-activation")
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, lifecycle.gate.Invalid) as error:
        raise SystemExit(f"ARM activation receipt refused: {error}")
