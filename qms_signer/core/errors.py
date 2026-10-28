"""Exceptions raised by the core."""


class QmsError(Exception):
    """Base class for every error the core raises on purpose."""


class FormatError(QmsError):
    """A signature message, tag object or tag name breaks the format."""


class DocumentError(QmsError):
    """A controlled document cannot be parsed or put in canonical form."""


class PolicyError(QmsError):
    """policy.yaml or signers.yaml is invalid."""


class ToolError(QmsError):
    """git, ssh-keygen or openssl failed in a way the caller cannot handle."""
