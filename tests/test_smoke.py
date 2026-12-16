from netsentry import __version__


# Verify the package exposes the expected initial version string.
def test_version_is_defined() -> None:
    assert __version__ == "0.1.0"
