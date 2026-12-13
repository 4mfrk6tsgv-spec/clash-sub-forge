"""YAML dumping that survives mihomo's Go YAML parser.

PyYAML writes strings that look like numbers or booleans (a REALITY
short-id of "08", a password of "0123" or "off") as bare scalars.
Go YAML then reads them back as integers/booleans and stringifies them
lossily: "08" becomes "8" (an invalid REALITY short-id that makes
mihomo reject the entire config) and "0123" loses its leading zero
(a silently broken node). Any string a YAML 1.1 parser could mistake
for a non-string is therefore forced into single quotes.
"""
import re

import yaml

_RISKY_STR = re.compile(
    r"^(~|null|Null|NULL|true|True|TRUE|false|False|FALSE|"
    r"y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF|"
    r"[-+]?[0-9][0-9_]*(\.[0-9_]*)?([eE][-+]?[0-9]+)?|"
    r"[-+]?\.[0-9]+|0x[0-9a-fA-F_]+|0o[0-7_]+)$"
)


class SafeDumper(yaml.SafeDumper):
    """SafeDumper with the risky-string quoting rule above."""


def _str_representer(dumper, data):
    style = "'" if _RISKY_STR.match(data) else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


SafeDumper.add_representer(str, _str_representer)


def dump_yaml(data, stream):
    yaml.dump(data, stream, Dumper=SafeDumper, allow_unicode=True, sort_keys=False)
