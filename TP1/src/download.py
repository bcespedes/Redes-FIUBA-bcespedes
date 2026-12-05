import os

import lib.cli as cli
import lib.client as client
from lib import dto


def _verify_directory(path: str, verbose: bool, quiet: bool) -> None:

    '''
    Ensure the destination directory exists, creating it if necessary.
    '''

    if not os.path.exists(path):
        if not quiet:
            print(f"Directory {path} does not exist. Creating it.")
        os.makedirs(path)
    elif not os.path.isdir(path):
        print(f"Path {path} exists but is not a directory. "
              f"Please provide a valid directory path.")
        exit(1)


def _resolve_protocol(raw: str) -> str:

    '''
    Return GO_BACK_N if requested, otherwise fall back to STOP_AND_WAIT.
    '''

    return (
        dto.Protocol.GO_BACK_N if raw == dto.Protocol.GO_BACK_N
        else dto.Protocol.STOP_AND_WAIT
    )


def _log_args(args) -> None:

    print(
        f"Arguments parsed successfully:\n"
        f"  Verbose:     {args.verbose}\n"
        f"  Quiet:       {args.quiet}\n"
        f"  Host:        {args.host}\n"
        f"  Port:        {args.port}\n"
        f"  Destination: {args.dst}\n"
        f"  Name:        {args.name}\n"
        f"  Protocol:    {args.protocol}"
    )


def main() -> None:

    parser = cli.create_parser(
        description="Download a file from the server.",
        usage=(
            "download [-h] [-v | -q] [-H ADDR] [-p PORT] "
            "[-d FILEPATH] [-n FILENAME] [-r PROTOCOL]"
        )
    )
    cli.add_destination_arg(parser)
    cli.add_name_arg(parser)
    cli.add_protocol_arg(parser)

    args = parser.parse_args()

    if args.verbose:
        _log_args(args)

    _verify_directory(args.dst, args.verbose, args.quiet)

    protocol = _resolve_protocol(args.protocol)
    client.Client(
        args.host, args.port, args.dst, args.name,
        protocol, args.verbose, args.quiet
    ).start(dto.Action.DOWNLOAD)


if __name__ == "__main__":

    main()
