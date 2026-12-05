import os

import lib.cli as cli
import lib.client as client
from lib import dto


def _verify_file_exists(directory: str, filename: str) -> None:

    '''
    Exit with an error message if the source file cannot be found.
    '''

    if not os.path.exists(directory):
        print(f"Directory {directory!r} does not exist.")
        exit(1)

    filepath = os.path.join(directory, filename)
    if not os.path.isfile(filepath):
        print(f"File {filepath!r} does not exist.")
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
        f"  Verbose:  {args.verbose}\n"
        f"  Quiet:    {args.quiet}\n"
        f"  Host:     {args.host}\n"
        f"  Port:     {args.port}\n"
        f"  Source:   {args.src}\n"
        f"  Name:     {args.name}\n"
        f"  Protocol: {args.protocol}"
    )


def main() -> None:

    parser = cli.create_parser(
        description="Upload a file to the server.",
        usage=(
            "upload [-h] [-v | -q] [-H ADDR] [-p PORT] "
            "[-s FILEPATH] [-n FILENAME] [-r PROTOCOL]"
        )
    )
    cli.add_source_arg(parser)
    cli.add_name_arg(parser)
    cli.add_protocol_arg(parser)

    args = parser.parse_args()

    if args.verbose:
        _log_args(args)

    _verify_file_exists(args.src, args.name)

    protocol = _resolve_protocol(args.protocol)
    client.Client(
        args.host, args.port, args.src, args.name,
        protocol, args.verbose, args.quiet
    ).start(dto.Action.UPLOAD)


if __name__ == "__main__":

    main()
