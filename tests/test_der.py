"""DER and PEM helper tests."""

from cbom_scanner.der import der_tlv, encode_oid, extract_oids, iter_pem_blocks, walk_der


def test_walk_and_extract_oid() -> None:
    oid = encode_oid("1.2.840.113549.1.1.1")
    blob = der_tlv(0x30, der_tlv(0x06, oid))
    assert extract_oids(blob) == ["1.2.840.113549.1.1.1"]
    tags = [tag for tag, _ in walk_der(blob)]
    assert 0x30 in tags
    assert 0x06 in tags


def test_iter_pem_blocks() -> None:
    pem = """-----BEGIN CERTIFICATE-----
MAswCQYHKoZIzj0CAQY=
-----END CERTIFICATE-----
"""
    blocks = list(iter_pem_blocks(pem))
    assert len(blocks) == 1
    assert blocks[0][0] == "CERTIFICATE"
    assert blocks[0][1]
