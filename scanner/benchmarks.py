from scanner.models import Control

BENCHMARK = "CIS Microsoft Azure Foundations"
VERSION = "7.0.0"


def cis(id: str, title: str) -> Control:
    """Build a Control for the CIS benchmark version above."""
    return Control(
        benchmark=BENCHMARK,
        version=VERSION,
        id=id,
        title=title,
    )


BENCHMARKS: dict[str, list[Control]] = {
    "STG-001": [
        cis(
            "9.2.5",
            "Ensure that 'Allow Blob anonymous access' is Set to 'Disabled' (Automated)",
        )
    ],
    "STG-002": [
        cis(
            id="9.2.3",
            title="Ensure that 'Secure transfer required' is Set to 'Enabled' (Automated)",
        )
    ],
    "KV-001": [
        cis(
            id="8.3.8",
            title="Ensure 'Purge protection' is Set to 'Enabled' (Automated)",
        )
    ],
    "NSG-001": [
        cis(
            id="7.1.5",
            title="Ensure that SSH Access from the Internet is Evaluated and Restricted (Automated)",
        ),
        cis(
            id="7.1.1",
            title="Ensure that RDP Access from the Internet is Evaluated and Restricted (Automated)",
        ),
    ],
}
