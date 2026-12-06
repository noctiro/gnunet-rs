"""Local imports for controls that replay evidence produced by CI."""

from pathlib import Path
import sys


def configure_reference_imports():
    """Find the shared reference contracts and CI's flat replay modules."""
    tools = Path(__file__).resolve().parents[1]
    roots = (str(tools), str(tools / "ci" / "reference"))
    # The suite's own directory keeps precedence over shared helpers.
    sys.path[1:1] = [root for root in roots if root not in sys.path]
