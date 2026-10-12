"""Project-approved comparison targets from SRS Appendix B."""

from __future__ import annotations

from .models import Dbms

SUPPORTED_VERSIONS: dict[Dbms, tuple[str, ...]] = {
    Dbms.MONGODB: ("4.4.0", "5.0.0", "6.0.0", "7.0.0"),
    Dbms.CASSANDRA: ("3.0.0", "3.11.0", "4.0.0", "4.1.0"),
}
