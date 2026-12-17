"""Compare an owner-built Windows DLL with a reviewed, dense C export contract."""
import argparse
import json
from pathlib import Path
import re
import sys

import pefile


MACHINES = {'x86': (0x14C, 0x10B), 'x64': (0x8664, 0x20B), 'arm64': (0xAA64, 0x20B)}
MAX_EXPORTS = 4096
MAX_BYTES = 128 * 1024 * 1024


class Rejected(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def contract(records):
    expected = {}
    names = set()
    require(0 < len(records) <= MAX_EXPORTS, 'invalid_contract')
    for record in records:
        match = re.fullmatch(r'([1-9][0-9]{0,4}):([A-Za-z_][A-Za-z0-9_]{0,254})', record)
        require(match, 'invalid_contract')
        ordinal = int(match[1])
        name = match[2].encode('ascii')
        require(ordinal <= 65535 and ordinal not in expected and name not in names, 'invalid_contract')
        expected[ordinal] = name
        names.add(name)
    require(max(expected) - min(expected) + 1 == len(expected), 'sparse_contract')
    return expected


def verify(path, machine, records):
    expected = contract(records)
    require(not path.is_symlink() and path.is_file(), 'not_regular')
    with path.open('rb') as stream:
        image = stream.read(MAX_BYTES + 1)
    require(len(image) <= MAX_BYTES, 'image_limit')
    with pefile.PE(data=image, fast_load=True) as binary:
        header = binary.FILE_HEADER
        optional = binary.OPTIONAL_HEADER
        require(header.Characteristics & 0x2002 == 0x2002, 'not_dll')
        require((header.Machine, optional.Magic) == MACHINES[machine], 'machine_mismatch')
        require(0 < header.NumberOfSections == len(binary.sections) <= 96, 'section_count')
        require(optional.DATA_DIRECTORY, 'missing_directory')
        directory = optional.DATA_DIRECTORY[0]
        require(directory.VirtualAddress and 40 <= directory.Size <= 4 * 1024 * 1024, 'export_directory')
        prefix = binary.get_data(directory.VirtualAddress, 40)
        require(len(prefix) == 40, 'export_directory')
        functions = int.from_bytes(prefix[20:24], 'little')
        named = int.from_bytes(prefix[24:28], 'little')
        require(functions == named == len(expected), 'export_count')
        binary.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        exports = getattr(binary, 'DIRECTORY_ENTRY_EXPORT', None)
        require(exports and len(exports.symbols) == functions, 'incomplete_exports')
        require(exports.name and exports.name.lower() == path.name.encode('ascii').lower(), 'library_name')
        require(exports.struct.Base == min(expected), 'ordinal_base')
        seen = set()
        for symbol in exports.symbols:
            require(symbol.name and symbol.ordinal not in seen, 'ambiguous_export')
            require(expected.get(symbol.ordinal) == symbol.name, 'export_mismatch')
            seen.add(symbol.ordinal)
            address = symbol.address
            require(symbol.forwarder is None and not (
                directory.VirtualAddress <= address < directory.VirtualAddress + directory.Size
            ), 'forwarded_export')
            section = binary.get_section_by_rva(address)
            require(section and section.IMAGE_SCN_MEM_EXECUTE and
                    0 <= address - section.VirtualAddress < min(section.SizeOfRawData, section.Misc_VirtualSize)
                    and len(binary.get_data(address, 1)) == 1, 'not_code')
        return {'ok': True, 'machine': machine, 'exports': len(seen)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--machine', choices=MACHINES, required=True)
    parser.add_argument('--export', dest='exports', required=True, action='append', metavar='ORDINAL:NAME')
    args = parser.parse_args()
    try:
        report = verify(args.dll, args.machine, args.exports)
    except Rejected as error:
        report = {'ok': False, 'reason': str(error)}
    except (pefile.PEFormatError, OSError, ValueError, IndexError, OverflowError, AttributeError):
        report = {'ok': False, 'reason': 'invalid_or_unreadable'}
    print(json.dumps(report, sort_keys=True))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
