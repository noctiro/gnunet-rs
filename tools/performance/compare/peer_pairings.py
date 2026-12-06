"""Report labels shared by the mixed peer runner and summary."""

RECEIVER_COMPARISON = "receiver-implementation"
SENDER_SECTIONS = {"c": "c_sender", "rust": "rust_sender"}
MIXED_DEPLOYMENTS = {f"{sender}_to_{receiver}": (sender, receiver)
                     for sender in SENDER_SECTIONS for receiver in SENDER_SECTIONS}
