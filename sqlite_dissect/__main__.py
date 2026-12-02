from sqlite_dissect.entrypoint import cli

if __name__ == "__main__":
    """
    Allow invocation as ``python -m sqlite_dissect ...`` in addition to the installed
    ``sqlite_dissect`` console script and the repository-root ``python main.py`` wrapper.
    """
    cli()
