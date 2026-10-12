"""CVE risk catalog for MongoDB and Apache Cassandra."""

from .config import SUPPORTED_VERSIONS
from .models import Dbms, Severity

__all__ = ["Dbms", "Severity", "SUPPORTED_VERSIONS"]
