from binascii import unhexlify

import cbor2
import pytest

from pycose.algorithms import CoseAlgorithm, EdDSA, Ed25519 as Ed25519Alg
from pycose.exceptions import CoseException, CoseIllegalAlgorithm, CoseIllegalKeyOps
from pycose.headers import Algorithm, KID
from pycose.keys import OKPKey, EC2Key
from pycose.keys.cosekey import CoseKey
from pycose.keys.keyops import SignOp, VerifyOp
from pycose.messages.sign1message import Sign1Message

# RFC 8032, Section 7.1, TEST 1 key pair.
RFC8032_TEST1_D = unhexlify('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
RFC8032_TEST1_X = unhexlify('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')

# COSE_Sign1 (tagged) with protected header {1: -19} (Ed25519, RFC 9864, Section 2.2), unprotected header
# {4: b'11'} and payload "This is the content.", signed with the RFC 8032 TEST 1 key. Ed25519 is deterministic,
# so these bytes are reproducible from the key and the Sig_structure alone.
ED25519_SIGN1 = unhexlify(
    'd28443a10132a10442313154546869732069732074686520636f6e74656e742e5840'
    'd492f52368492eefde152b706cced7c257bade0d041020909154f68b9b375ccc'
    '058a5ebf6da9e526a7e56abdfdefce6f73dc08fb4bd7667e471986c12f81c705')


def test_ed25519_fully_specified_identifier():
    assert CoseAlgorithm.from_id(-19) is Ed25519Alg
    assert CoseAlgorithm.from_id('ED25519') is Ed25519Alg
    assert CoseAlgorithm.from_id(-8) is EdDSA


def test_ed25519_sign1_verify_vector():
    msg = Sign1Message.decode(ED25519_SIGN1)
    msg.key = OKPKey(crv='ED25519', x=RFC8032_TEST1_X)

    assert msg.get_attr(Algorithm) is Ed25519Alg
    assert msg.verify_signature()


def test_ed25519_sign1_sign_vector():
    msg = Sign1Message(phdr={Algorithm: Ed25519Alg}, uhdr={KID: b'11'}, payload=b'This is the content.')
    msg.key = OKPKey(crv='ED25519', x=RFC8032_TEST1_X, d=RFC8032_TEST1_D)

    assert msg.encode() == ED25519_SIGN1


def test_ed25519_sign1_tampered_payload():
    msg = Sign1Message.decode(ED25519_SIGN1)
    msg.payload = b'This is the content!'
    msg.key = OKPKey(crv='ED25519', x=RFC8032_TEST1_X)

    assert not msg.verify_signature()


def test_ed25519_rejects_ed448_key():
    msg = Sign1Message(phdr={Algorithm: Ed25519Alg}, payload=b'This is the content.')
    msg.key = OKPKey.generate_key(crv='ED448')

    with pytest.raises(CoseException) as excinfo:
        msg.encode()

    assert "Illegal curve for Ed25519" in str(excinfo.value)


def test_sign1_encoding(test_sign1):
    test_input = test_sign1['input']
    test_output = test_sign1['output']

    msg = Sign1Message(
        phdr=test_input['protected'],
        uhdr=test_input['unprotected'],
        payload=test_input['plaintext'],
        external_aad=test_input['external_aad'])

    assert msg.phdr_encoded == test_output['protected']
    assert msg.uhdr_encoded == test_output['unprotected']

    assert msg._create_sig_structure() == test_output['structure']

    key = CoseKey.from_dict(test_sign1["cek"])
    key.key_ops = [SignOp, VerifyOp]
    msg.key = key

    assert msg.compute_signature() == test_output['signature']
    assert cbor2.loads(msg.encode(tag=test_sign1['cbor_tag'])) == test_output['result']


def test_sign1_decoding(test_sign1):
    if not test_sign1['cbor_tag']:
        pytest.skip("Missing CBOR tag")

    test_input = test_sign1['input']
    test_output = test_sign1['output']

    msg = Sign1Message.decode(cbor2.dumps(test_output['result']))
    msg.external_aad = test_input['external_aad']

    key = CoseKey.from_dict(test_sign1["cek"])
    key.key_ops = [VerifyOp]
    msg.key = key

    assert msg.phdr == test_input['protected']
    assert msg.uhdr == test_input['unprotected']

    assert msg.verify_signature()


def test_detached_payload():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    msg = Sign1Message(phdr={'ALG': 'ES256'})
    msg.key = ec2_key

    encoded = msg.encode(detached_payload=payload)

    msg = Sign1Message.decode(encoded)
    msg.key = ec2_key

    assert msg.payload is None

    assert msg.verify_signature(detached_payload=payload)


def test_attach_payload():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    # Sign with detached payload
    msg = Sign1Message(phdr={'ALG': 'ES256'})
    msg.key = ec2_key
    encoded = msg.encode(detached_payload=payload)

    # Decode, attach payload, and re-encode
    msg = Sign1Message.decode(encoded)
    msg.payload = payload
    sig = msg.signature
    encoded = msg.encode(sign=False)

    # Decode and verify
    msg = Sign1Message.decode(encoded)
    msg.key = ec2_key
    assert msg.verify_signature()

    # Make sure re-encoding didn't change the signature
    assert msg.signature == sig


def test_detach_payload():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    # Sign with attached payload
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload=payload)
    msg.key = ec2_key
    encoded = msg.encode()

    # Decode, detach payload, and re-encode
    msg = Sign1Message.decode(encoded)
    msg.payload = None
    sig = msg.signature
    encoded = msg.encode(sign=False)

    # Decode and verify
    msg = Sign1Message.decode(encoded)
    msg.key = ec2_key
    assert msg.verify_signature(detached_payload=payload)

    # Make sure re-encoding didn't change the signature
    assert msg.signature == sig


def test_fail_on_missing_payload_signing():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    msg = Sign1Message(phdr={'ALG': 'ES256'})
    msg.key = ec2_key

    with pytest.raises(CoseException, match="Missing payload"):
        msg.encode()


def test_fail_on_missing_payload_verification():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    msg = Sign1Message(phdr={'ALG': 'ES256'})
    msg.key = ec2_key
    encoded = msg.encode(detached_payload=payload)

    msg = Sign1Message.decode(encoded)
    msg.key = ec2_key

    with pytest.raises(CoseException, match="Missing payload"):
        msg.verify_signature()


@pytest.mark.parametrize('alg', ['ES384', 'ES512'])
def test_fail_on_non_matching_algorithms_phdr(alg):
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload="signed message".encode('utf-8'))

    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': alg})
    msg.key = ec2_key

    with pytest.raises(CoseIllegalAlgorithm) as excinfo:
        msg.encode()

    assert "Conflicting algorithms" in str(excinfo.value)


@pytest.mark.parametrize('ops',
                         ['VERIFY', 'ENCRYPT', 'DECRYPT', 'WRAP', 'UNWRAP',
                          'DERIVE_KEY', 'DERIVE_BITS', 'MAC_CREATE', 'MAC_VERIFY'])
def test_fail_on_illegal_keyops_signing(ops):
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload="signed message".encode('utf-8'))

    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'KEY_OPS': [ops]})
    msg.key = ec2_key

    with pytest.raises(CoseIllegalKeyOps) as excinfo:
        msg.encode()

    assert "Illegal key operations specified." in str(excinfo.value)


@pytest.mark.parametrize('ops',
                         ['SIGN', 'ENCRYPT', 'DECRYPT', 'WRAP', 'UNWRAP',
                          'DERIVE_KEY', 'DERIVE_BITS', 'MAC_CREATE', 'MAC_VERIFY'])
def test_fail_on_illegal_keyops_verifying(ops):
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload="signed message".encode('utf-8'))

    ec2_key = EC2Key.generate_key(crv='P_256')
    msg.key = ec2_key

    msg = msg.encode()

    msg = Sign1Message.decode(msg)
    # set an illegal key op
    if ops in {'ENCRYPT', 'DECRYPT', 'WRAP', 'UNWRAP', 'MAC_CREATE', 'MAC_VERIFY'}:
        with pytest.raises(CoseIllegalKeyOps) as excinfo:
            ec2_key.key_ops = [ops]

        assert "Invalid COSE key operation" in str(excinfo.value)
        return
    else:
        ec2_key.key_ops = [ops]

    msg.key = ec2_key

    with pytest.raises(CoseIllegalKeyOps) as excinfo:
        msg.verify_signature()

    assert "Illegal key operations specified." in str(excinfo.value)
