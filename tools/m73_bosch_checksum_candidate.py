"""Conservative offline application-CRC candidate for 30 measured M73 images.

The guards recognize measured CRC code, table, ID and unchanged boot/code prefix.
They do not classify mutable bytes as calibration or make arbitrary edits safe. This module does not enable product save or repair boot CRC.
"""
from dataclasses import dataclass
from hashlib import sha256
import struct

SIZE = 0x90000
POLYNOMIAL = 0x04C11DB7
RESIDUE = 0xC704DD7B

class UnsupportedProfile(ValueError):
    pass

@dataclass(frozen=True)
class Profile:
    name: str
    software: str
    identifier_offset: int
    updater: int
    field: int
    table: int
    code_sha256: str
    protected_sha256: str

@dataclass(frozen=True)
class Mismatch:
    stored: bytes
    calculated: bytes
    residue: int


def _table():
    values = []
    for index in range(256):
        value = index << 24
        for _ in range(8):
            value = ((value << 1) ^ (POLYNOMIAL if value & 0x80000000 else 0)) & 0xFFFFFFFF
        values.append(value)
    return tuple(values)

TABLE = _table()
TABLE_BYTES = struct.pack('<256I', *TABLE)


def protected_digest(image: bytes, field: int) -> str:
    # Exact known boot/code/format bytes, including the ignored hardware window.
    return sha256(image[:0x70000] + image[field+4:]).hexdigest()


def crc(image: bytes, end: int) -> int:
    value = 0xFFFFFFFF
    for start, stop, zero in ((0, min(end, 0x8000), False),
                              (0x8000, min(end, 0x18000), True),
                              (0x18000, end, False)):
        for offset in range(start, stop):
            byte = 0 if zero else image[offset]
            value = ((value << 8) ^ TABLE[((value >> 24) ^ byte) & 255]) & 0xFFFFFFFF
    return value


def params(data: bytes | bytearray) -> Profile:
    image = bytes(data)
    if len(image) != SIZE:
        raise UnsupportedProfile('M73 application CRC candidate requires measured 0x90000 format')
    for profile in PROFILES:
        sw = profile.software.encode('ascii')
        if image[profile.identifier_offset:profile.identifier_offset+len(sw)] != sw:
            continue
        if sha256(image[profile.updater:profile.updater+0x19C]).hexdigest() != profile.code_sha256:
            continue
        if image[profile.table:profile.table+1024] != TABLE_BYTES:
            continue
        if protected_digest(image, profile.field) != profile.protected_sha256:
            continue
        return profile
    raise UnsupportedProfile('unknown code, boot, identifier, CRC table or protected format bytes')


def verify(data: bytes | bytearray) -> tuple[Mismatch, ...]:
    image = bytes(data)
    profile = params(image)
    expected = (crc(image, profile.field) ^ 0xFFFFFFFF).to_bytes(4, 'big')
    stored = image[profile.field:profile.field+4]
    residue = crc(image, profile.field+4)
    return () if stored == expected and residue == RESIDUE else (Mismatch(stored, expected, residue),)


def repair(data: bytes | bytearray) -> bytes:
    image = bytes(data)
    profile = params(image)
    staged = bytearray(image)
    staged[profile.field:profile.field+4] = (crc(image, profile.field) ^ 0xFFFFFFFF).to_bytes(4, 'big')
    result = bytes(staged)
    if verify(result):
        raise AssertionError('application CRC repair failed')
    if result[:profile.field] != image[:profile.field] or result[profile.field+4:] != image[profile.field+4:]:
        raise AssertionError('application CRC repair changed non-field bytes')
    return result

# Measured code/format profiles. These are guards, not whole-image identity hashes.
PROFILES = (
    Profile('A3028RA01.bin', 'A3028RA01', 0x82778, 0x5cfc2, 0x8fc3c, 0x300c6, 'aff9f861d7b889f8e866a170c004c5a129394efbcd0352906a9b24a3829e10d5', '1497ed5b5cc4d57c3e43dd65a0966393b7be731a4dfafd396448784b523d73df'),
    Profile('A3028RA01_v2.bin', 'A3028RA01', 0x8276c, 0x5d8ba, 0x8fb3c, 0x300c6, '60bfd1681d74eace2a291640e9d8b9048a0e267de5c598843ab1c7ebc3260fd8', 'd60481c193418095e178f08f2ab5f5663ab0d2b5a81515fcc8e6eaa6f3b64c10'),
    Profile('A308DA01.bin', 'A308DA01', 0x82730, 0x5da26, 0x8fadc, 0x300c6, 'aae27f52b28a45083273ad2f3c5708e6f387ba87be84b223dc8671455c1969a8', 'f974f9e4f1b556c91008fda0f76039a78c2f0080b9de964c916affb627a33985'),
    Profile('A308DA02.bin', 'A308DA02', 0x82732, 0x5da8e, 0x8fadc, 0x300c6, '62895aa12da3f2420317d88b6d0d59adf46dca806ac95d43c0b1951ebbffd977', 'f46d1e4b1afeaed75d865022ea235d508304fe6cc38a68dfbf294015efdfe10d'),
    Profile('A308DB03.bin', 'A308DB03', 0x82784, 0x5c9b6, 0x8fc0c, 0x300c6, 'b8b718f1bc8a4c2fa88f7341b52bb24e51e24cd92983332fe206d02225b6225b', 'c3cbb45e5f509b4e6575d11c0e8fb530e125e5c51dd85c0bb3b4d7356a4836a4'),
    Profile('A308DB04.bin', 'A308DB04', 0x82784, 0x5c9b6, 0x8fc0c, 0x300c6, 'b8b718f1bc8a4c2fa88f7341b52bb24e51e24cd92983332fe206d02225b6225b', 'c3cbb45e5f509b4e6575d11c0e8fb530e125e5c51dd85c0bb3b4d7356a4836a4'),
    Profile('A317DA02.bin', 'A317DA02', 0x82732, 0x1fce4, 0x8fadc, 0x300c6, '6e175065b87b2954894e3a798b3b077959a3d60beddb80575040cc6e71c15ec3', '7353e746c80a60dc5e9e8333600e01a151d8e3d8522f2caae6a23ecd5a05fb0f'),
    Profile('A317DA03.bin', 'A317DA03', 0x82732, 0x1fce4, 0x8fadc, 0x300c6, '6e175065b87b2954894e3a798b3b077959a3d60beddb80575040cc6e71c15ec3', '7353e746c80a60dc5e9e8333600e01a151d8e3d8522f2caae6a23ecd5a05fb0f'),
    Profile('A317DB04.bin', 'A317DB04', 0x7295a, 0x8a68a, 0x8e10c, 0x30088, 'a3d5ad6ec46e54c552960c92240ca6fbba780bd9a8c3e8a86cca267c234eba79', '3da394b126a19ca187687013c85bad9e6c9d3cb7ce08caf3b8cf1b3f61a24c5c'),
    Profile('A373CA01.bin', 'A373CA01', 0x7295a, 0x8a766, 0x8e42c, 0x30088, 'b8bd39b7254b63f33cf044301da24fe9600e2caae8ca3d3e68f936b95f054cee', 'ad0241a2f65ade8b3e1a76083998c12616200d07af502a328d09b63d0651fa22'),
    Profile('A373CA02.bin', 'A373CA02', 0x7295a, 0x8a766, 0x8e42c, 0x30088, 'b8bd39b7254b63f33cf044301da24fe9600e2caae8ca3d3e68f936b95f054cee', 'ad0241a2f65ade8b3e1a76083998c12616200d07af502a328d09b63d0651fa22'),
    Profile('A373DA01.bin', 'A373DA01', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', '9d68c82e136ff9ebecd329904ceb0e6b162f9fd8c1fef18316833acbc50453fa'),
    Profile('A373DA02.bin', 'A373DA02', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', '9d68c82e136ff9ebecd329904ceb0e6b162f9fd8c1fef18316833acbc50453fa'),
    Profile('A373DA02_31.bin', 'A373DA02', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', 'ac3a756c8819e5bd40138d9043575091a7b01416485086b4ca83c88869226636'),
    Profile('A373DB03.bin', 'A373DB03', 0x72958, 0x8a554, 0x8e26c, 0x30088, 'a347b9c481d6570fb9bd6d8fa6bf1bc83cd87611a9ebe0637a510ebebd3dac67', 'd18ac2c678b8f1b7b29fddb2047e48c220a70d1fdbd7a9bdc1cf1260264887c1'),
    Profile('A373DB04.bin', 'A373DB04', 0x72958, 0x8a554, 0x8e26c, 0x30088, 'a347b9c481d6570fb9bd6d8fa6bf1bc83cd87611a9ebe0637a510ebebd3dac67', 'd18ac2c678b8f1b7b29fddb2047e48c220a70d1fdbd7a9bdc1cf1260264887c1'),
    Profile('I308DA02.bin', 'I308DA02', 0x82732, 0x5da8e, 0x8fadc, 0x300c6, '62895aa12da3f2420317d88b6d0d59adf46dca806ac95d43c0b1951ebbffd977', '764d113e25523ffe9fea8766dccc56d425353668e185a6d84418103d91ba7c6e'),
    Profile('I308DB03.bin', 'I308DB03', 0x82784, 0x5c9b6, 0x8fc0c, 0x300c6, 'b8b718f1bc8a4c2fa88f7341b52bb24e51e24cd92983332fe206d02225b6225b', 'f61f03c18d503f81865e967ce1294305564ca49bd7fa57688550241ccde41abc'),
    Profile('I308DB04.bin', 'I308DB04', 0x82784, 0x5c9b6, 0x8fc0c, 0x300c6, 'b8b718f1bc8a4c2fa88f7341b52bb24e51e24cd92983332fe206d02225b6225b', 'f61f03c18d503f81865e967ce1294305564ca49bd7fa57688550241ccde41abc'),
    Profile('I317DA02.bin', 'I317DA02', 0x82732, 0x1fce4, 0x8fadc, 0x300c6, '6e175065b87b2954894e3a798b3b077959a3d60beddb80575040cc6e71c15ec3', '350de08d75b0ed445ffac21981490cd7ed0df099e0ee81121fa53a971e0f5adc'),
    Profile('I317DA03.bin', 'I317DA03', 0x82732, 0x1fce4, 0x8fadc, 0x300c6, '6e175065b87b2954894e3a798b3b077959a3d60beddb80575040cc6e71c15ec3', '350de08d75b0ed445ffac21981490cd7ed0df099e0ee81121fa53a971e0f5adc'),
    Profile('I317DB04.bin', 'I317DB04', 0x7295a, 0x8a68a, 0x8e10c, 0x30088, 'a3d5ad6ec46e54c552960c92240ca6fbba780bd9a8c3e8a86cca267c234eba79', 'ee847702ab9bbf0bc80cd1af116723a8efcf53722e7b7a191e55cf590e5339bf'),
    Profile('I373CA01.bin', 'I373CA01', 0x7295a, 0x8a766, 0x8e42c, 0x30088, 'b8bd39b7254b63f33cf044301da24fe9600e2caae8ca3d3e68f936b95f054cee', 'bd09a0c9d63b20385985675ca41a11080b5e10aaf29c21eb5d380affe75e959e'),
    Profile('I373CA02.bin', 'I373CA02', 0x7295a, 0x8a766, 0x8e42c, 0x30088, 'b8bd39b7254b63f33cf044301da24fe9600e2caae8ca3d3e68f936b95f054cee', 'bd09a0c9d63b20385985675ca41a11080b5e10aaf29c21eb5d380affe75e959e'),
    Profile('I373DA01.bin', 'I373DA01', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', '29a985fbc414456ca8fa54a8bbb05b226cc77788cf03e46e21100ba4e439c400'),
    Profile('I373DA02.bin', 'I373DA02', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', '29a985fbc414456ca8fa54a8bbb05b226cc77788cf03e46e21100ba4e439c400'),
    Profile('I373DA02_2.bin', 'I373DA02', 0x72938, 0x8bfc2, 0x8fbac, 0x30088, 'fe2c64f12612e27a755dda5571a5b64a5917839d0990a6971b7e11cf408d636f', '29a985fbc414456ca8fa54a8bbb05b226cc77788cf03e46e21100ba4e439c400'),
    Profile('I373DB03.bin', 'I373DB03', 0x72958, 0x8a554, 0x8e26c, 0x30088, 'a347b9c481d6570fb9bd6d8fa6bf1bc83cd87611a9ebe0637a510ebebd3dac67', '64a474f5b349452ba7e87255b49d6bb37a8f918e4797b5ca37ae8b4a4fe6de94'),
    Profile('I373DB04.bin', 'I373DB04', 0x72958, 0x8a554, 0x8e26c, 0x30088, 'a347b9c481d6570fb9bd6d8fa6bf1bc83cd87611a9ebe0637a510ebebd3dac67', '64a474f5b349452ba7e87255b49d6bb37a8f918e4797b5ca37ae8b4a4fe6de94'),
    Profile('I373DB04_alt.bin', 'I373DB04', 0x72958, 0x8a554, 0x8e26c, 0x30088, 'a347b9c481d6570fb9bd6d8fa6bf1bc83cd87611a9ebe0637a510ebebd3dac67', '64a474f5b349452ba7e87255b49d6bb37a8f918e4797b5ca37ae8b4a4fe6de94'),
)
