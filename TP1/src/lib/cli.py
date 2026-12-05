import argparse

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_STORAGE = "./storage"
DEFAULT_SRC = "./media"
DEFAULT_DST = "./download"
DEFAULT_NAME = "file"
DEFAULT_PROTOCOL = "STOP_AND_WAIT"


def create_parser(description: str, usage: str) -> argparse.ArgumentParser:

    parser = argparse.ArgumentParser(description=description, usage=usage)
    add_verbosity_args(parser)
    add_connection_args(parser)

    return parser


def add_verbosity_args(parser: argparse.ArgumentParser) -> None:

    verbosity_group = parser.add_mutually_exclusive_group()
    verbosity_group.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='increase output verbosity'
    )
    verbosity_group.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='decrease output verbosity'
    )


def add_connection_args(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-H', '--host',
        type=str,
        default=DEFAULT_HOST,
        help='server IP address'
    )
    parser.add_argument(
        '-p', '--port',
        type=int,
        default=DEFAULT_PORT,
        help='server port'
    )


def add_storage_arg(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-s', '--storage',
        type=str,
        default=DEFAULT_STORAGE,
        help='storage dir path'
    )


def add_source_arg(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-s', '--src',
        type=str,
        default=DEFAULT_SRC,
        help='source file path'
    )


def add_destination_arg(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-d', '--dst',
        type=str,
        default=DEFAULT_DST,
        help='destination file path'
    )


def add_name_arg(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-n', '--name',
        type=str,
        default=DEFAULT_NAME,
        help='file name'
    )


def add_protocol_arg(parser: argparse.ArgumentParser) -> None:

    parser.add_argument(
        '-r', '--protocol',
        type=str,
        default=DEFAULT_PROTOCOL,
        help='error recovery protocol'
    )
