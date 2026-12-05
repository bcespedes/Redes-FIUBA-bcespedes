import lib.cli as cli
import lib.server as server


def _log_args(args) -> None:

    print(
        f"Arguments parsed successfully:\n"
        f"  Verbose: {args.verbose}\n"
        f"  Quiet:   {args.quiet}\n"
        f"  Host:    {args.host}\n"
        f"  Port:    {args.port}\n"
        f"  Storage: {args.storage}"
    )


def main() -> None:

    parser = cli.create_parser(
        description="Launch the file-transfer server.",
        usage="start-server [-h] [-v | -q] [-H ADDR] [-p PORT] [-s DIRPATH]"
    )
    cli.add_storage_arg(parser)

    args = parser.parse_args()

    if args.verbose:
        _log_args(args)

    server.Server(
        args.host, args.port, args.storage,
        args.verbose, args.quiet
    ).start()


if __name__ == "__main__":

    main()
