# Public Key Directory Specification

This document defines the Fediverse End-to-End Encryption Public Key Directory (FediE2EE-PKD), which consists of 
ActivityPub-enabled directory server software, a protocol for communicating with the directory server, and integration
with a transparent, append-only data structure (e.g., based on Merkle trees).

* Current version: v0.8.0
* Authors: [Soatok Dreamseeker](https://github.com/soatok)

## Introduction

### Motivation

One of the challenges for building any cryptographic protocol in federated or peer-to-peer protocols is establishing
some sort of identity for the other parties. This is as true of systems for signing Git commits as it is for 
end-to-end encryption.

This challenge is not unique to federated systems and is usually solved by some sort of Public Key Infrastructure (PKI).

#### Public Key Infrastructures

The classic SSH approach to addressing this problem is "Trust On First Use". Simple yet effective in many threat models.
The obvious downside of "Trust On First Use" is that it creates a race condition that an attacker can exploit to get
their substitute public key trusted first.

The earliest designs for SSL/TLS required the use of Certificate Authorities, whose public keys would be provided by
the Operating System as a root of trust. Each CA's public key would then be used to sign a cadre of intermediate
certificates, which could in turn be used to sign individual servers' public keys (in the form of Certificates).
The downside is that if any of these Certificate Authorities were compromised (as [has happened with nation states](https://www.wired.com/2012/05/flame/)),
the downstream security consequences are immense.

The OpenPGP solution to this problem is called Web of Trust, which involves a long chain of folks signing each other's
public keys. The reasoning goes, if your friend's public key was signed by Linus Torvalds, they're probably a legitimate
Linux kernel contributor. However, if you're trying to establish the identity of someone without strong pre-existing
social ties, this is not a very helpful system.

This historical context is an oversimplification, of course. It's possible to use SSH with certificate authorities, for
example.

In recent years, the cryptography community has moved towards transparency ledgers for important cryptographic designs.
Certificate Transparency logs make the issuance of TLS certificates publicly auditable. WhatsApp now uses a mechanism
called [Key Transparency](https://engineering.fb.com/2023/04/13/security/whatsapp-key-transparency/) to secure their
End-to-End Encryption.

To that end, we hope to build a PKI for the Fediverse primarily focused on transparency logs. It's important that our
solution does not rely on trusted third parties (i.e., Certificate Authorities) for the PKI to be secure.

#### Use Case

The primary use case is to support End-to-End Encryption for ActivityPub direct messages between users.

However, we also want to support developers seeking supplemental use cases (e.g., exchanging [age](https://github.com/FiloSottile/age)
public keys for encrypted file sharing).

### This Document

We propose a specification for a Public Key Directory server, which acts as both a storage layer and shim for a Merkle
Tree-based append-only data ledger.

We specify a protocol for communicating with the Public Key Directory server, which will mostly be performed in the
context of a Fediverse server.

We further specify a public JSON REST API for reading public keys for specific Fediverse users, that the Public Key
Directory software will implement.

Finally, we discuss some security considerations for building atop our Public Key Directory server.

### Out Of Scope

Client software behavior is not in scope for this document.

Fediverse server behavior is largely out of scope for this document, provided it correctly implements the protocol to
communicate with the Public Key Directory.

Backwards compatibility with existing systems (i.e., the PGP ecosystem) is a non-goal.

Legal compliance frameworks (e.g., GDPR) are largely out of scope. We make some design considerations that aim to 
alleviate specific technical issues that would otherwise *introduce* compliance obstacles, but go no further.
We are not lawyers; this document does not contain legal advice.

### Notation and Conventions

The key words "**MUST**", "**MUST NOT**", "**REQUIRED**", "**SHALL**", "**SHALL NOT**", "**SHOULD**", "**SHOULD NOT**",
"**RECOMMENDED**", "**MAY**", and "**OPTIONAL**" in this document are to be interpreted as described in 
[RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119).

## Concepts

### Identity Binding

This project will map ActivityPub Actor IDs to a set of one or more Public Keys. Optionally, some number of
Auxiliary Data records may also be supported, in order for other protocols to build atop the Public Key Directory (PKD).

The task of resolving aliases to Actor IDs is left to the client software.

### Actor ID Canonicalization

Actor IDs in the Public Key Directory are canonical HTTPS URLs. When comparing Actor IDs, implementations **MUST**
use byte-for-byte string comparison after canonicalization.

Canonicalization rules:

1. **URL Format**: If the input is already a URL (starts with `http://` or `https://`):
   * Validate that the URL is well-formed per [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986)
   * Normalize `http://` to `https://` (HTTPS is **REQUIRED** for all Actor IDs)
   * Preserve the URL path exactly as provided (case-sensitive)
   * Do not add or remove trailing slashes
2. **Handle Format**: If the input is in `user@domain` or `@user@domain` format:
   * Strip any leading `@` character
   * Use [WebFinger (RFC 7033)](https://datatracker.ietf.org/doc/html/rfc7033) to resolve the canonical Actor ID URL
   * The canonical URL is the `href` from the WebFinger response where `rel` equals `self` and `type` equals
     `application/activity+json`
3. **Internationalized Domain Names**: Implementations **SHOULD** convert internationalized domain names to ASCII
   using [IDNA (RFC 5891)](https://datatracker.ietf.org/doc/html/rfc5891) before performing WebFinger lookups.

Implementations **MUST NOT** perform additional URL normalization such as:

* Converting path segments to lowercase
* Removing default ports (`:443` for HTTPS)
* Percent-encoding normalization beyond what the origin server provides

This approach follows [ActivityPub's guidance](https://www.w3.org/TR/activitypub/) that Actor IDs are opaque
identifiers controlled by their origin server.

### Message Blocks

This project is built atop an append-only transparency log. Each accepted Protocol Message will be processed and 
appended to the ledger. The Public Key Directory software will maintain a current state of which public keys and 
auxiliary data are currently valid for a given Actor.

While the required plaintext attributes remain available, any other machine **MUST** be able to reproduce the same
Actor mappings, Fireproof flags, and revocation state as the Public Key Directory by replaying the entire message
history from the first block to the current one.

Any unexplained deviation from this behavior is considered an attempted attack on the system. Replay verifies state
transitions subject to the authorization-evidence limitation described in
[Understanding the role of signatures](#understanding-the-role-of-signatures-at-different-layers-of-the-protocol).

After attribute shredding the append-only ciphertext history remains verifiable. Independent reconstruction of state 
depends on the availability of the relevant attributes. An unreadable record is unknown state, not evidence that an 
Actor has never enrolled, migrated, or been revoked. A witness **MUST NOT** attest to complete state reconstruction
across such a gap. The protocol does not currently define a verifiable state-recovery mechanism for a new witness after
shredding. Forgetting attributes **MUST NOT** by itself authorize a new self-signed enrollment; servers must retain
enough state to enforce the enrollment rules or reject operations whose authorization they can no longer determine.

History remains immutable when the protocol [forgets users](#message-attribute-shreddability). This is achieved by 
committing encrypted fields to the Merkle tree, and storing an encryption key on the Public Key Directory server until
the encryption key's erasure is legally requested.

Each Protocol Message **MUST** be unique. Public Key Directory servers **MUST** reject any replayed Protocol Message,
even if it's otherwise valid.

Message uniqueness is enforced through the combination of:

1. **Message identity**: For ordinary signed Protocol Messages, the replay identifier is SHA-256 of the PAE-encoded
   signature input defined in [Protocol Signatures](#protocol-signatures), excluding the signature itself and unsigned
   hints. Implementations **MUST** reject an already accepted identifier. Randomized signing can produce different
   valid signatures for the same input, so signature comparison alone is insufficient.
2. **Merkle root freshness**: Where present, `recent-merkle-root` **MUST** satisfy the ledger-position freshness
   rules in [Recent Merkle Root](#recent-merkle-root-included-in-plaintext-commitments). Timestamp freshness is
   checked separately; a low-volume log may retain a qualifying root for a long time.
3. **Deduplication lifetime**: Implementations **MUST** retain accepted replay identifiers for as long as the messages
   could still satisfy both timestamp and root freshness rules. A cache **MAY** accelerate this check, but cache
   eviction or restart **MUST NOT** permit replay. Checkpoints use their canonical signed input as the replay identity;
   third-party revocations use the version and public key being revoked, independently of the token's signature bytes. 
   This last identifier is a permanent directory-wide revocation marker.

Implementations **SHOULD** provide a distinct error message for when a unique message has already been accepted and
processed by the system in a very recent period of time. This **MUST** be distinct from an error condition. 

### Public Key Encoding

Each public key will be encoded as an unpadded [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5) 
string prefixed by the cryptography protocol name followed by a colon.

For example:

```
mldsa44:W1PmQysRS473F_c2PSTaLE1_zADh4Z3i_XclrZAfSLPXcZrXHjGSQ-81Y2smOqG19YkRquBLByhSp0IgD5yJ-VdMSAurEY_cqGSFemBogTkQTL73kSOipVI45bareFTnOYHxKhWYVCyr8c1Ba8Fp-vhhXaOD5eqvJhxjjzfZuvYbJTtvK6mj8J--PxVIBLcVPrkpcgJdUqNHOkLOj3mSm6ZaQtPtkTgXuUtknM7fN6NmcE-Va3Q4mIrfTA7WM6mNFR9PEwkcwSzkzXsP2M1S02C1TGYsXGd0KCc8Ci2bWwCF7LwWE0MLHTecrvJzDHvVrDcVXWDCxMHRtKC6IDx-BAjxq1LDOApvu04IU8kpRnGxEg7-DFQ-KW6pxNVF3fAIj8IaROfRVAlYpRAhym8vQpqlhp4T7MD8TKojbu_NwvOwBKTpoe1WfmPjayfV98F7E4aE7V6asqyh_UuPBEaCTrIrIwRuN7elVfp07Oz1fR6NFMkRfw7VChReP0bP9L60pdX4SEXkN4kDSuebh9Dyg18Cl2EkS8gC781w7C7l_ByFscKwKcbFo5Lp7uiuT1cW1g6n26rvtc41uaxC6DfNctWJlWXhLj22X9qTmYmCjHMjywk0AUV6kJAyPBBwvFV8XcHHY6bu4vAyPNriz07uzEbfn3Uxc8Mjg5jlwJZ63PQ22OIwvJtHM8koenbb-6kW9hUA1MMa5AQycJm9M3-9O5K5ub0gGPWeK8rS24Vir9oW7X_X_ZZSbi53dZUpygvHwbrWQClJrXJTBfteB6w5ySXnoL1fw8wWJZr0ecNI4a8xyR1YdtGB4O1k0flVv3-3qrxe2nLVpYqP-cJ40wBBIaVwK-roShRvQlSnaeWhO2gf-tJfEu8EJDDLLjHTgosEMIEER3yFSfSbqb1uovWKLjZLQBDyZHpyeBbF7if3DUWGbdH7Z2e636aVFNFzLbBwIkVp0KKZWRfJI8gdtEcrPToh4AKEcqayQAvrd_D8JtxJCu7iVlXRjWK72TrYL1DN931KbtIx0nFjs5WFFS3gb51-wyw_qLKjCqGbIA17xoizR2L6BwFBZDawQQPQnytFoApMXKomQgcJOdhA1WlCLn5vQvT1RZMnRo1K_ZsLYw4rGdL9vZrjQP26K2_3aKuAwSIz-arg208mkIDf52LjZX1RmZXPv-fMPnPzvoGdjBoGte303kniqFCUXQ2A-tFr_YwaRi57Cn8VkVA5anOFRLHPGqpWXu3h3lStvUiZ9yEAXfZ1xWEJjYxTNlkRq7RUkVcxOygQV_GTKedh3lb3rXaI0CpyAzZZy2K-XVUr3vKNWyCkKFlZTSC62HxKSfyvL6COqvZ4UEWVt59emnTFjPIHv3J26EfBG08ePqeSwyotQzJPgOT92el98oiqvE6wnTLgCukhy_DlHhLybVmB2Lj1JWm9qhEfQdzfiiv66OVzp08jr4XlFgA1od8a85UgR12xKgzzKwb5iENZmURJKjpiJ_ujJYkmgYF00yJCTmQqlblVAxYvb760cDHFgtdhVLporThy7yS2iUzTTae0ADW6XXJbP7KRU_G-OQ6WHUAE4roCbFk7Rdv0Cg5gAtZlwjg0cCIiZxjUq1qYvIuLGZiQY1N-2lXv6A5d01RN4J9OGedLZfdrGHWiG-JbaucZOTAwDAxspzHpe_JiAhwbqxQ5MFrXXtZX5g6_N2KujU_XsqOYCOT2hSGr-z5Jvr4_8LjkqPQy3b0M1bYJ-QLzDw`
```

### Merkle Root Encoding

Each Merkle Root will be encoded as an unpadded [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5) 
string, prefixed with a distinct prefix for the current protocol version followed by a colon (currently, `pkd-mr-v1:`).

For example: `pkd-mr-v1:7TwKAbkiKCCQuCpDBV2GbkkkIDfMg2AmG7TMHqXBDJU`

### Protocol Signatures

Every ordinary [Protocol Message](#protocol-messages) will contain a digital signature. Unless otherwise specified, 
these signatures will always be calculated the same way:

Each digital signature will be calculated over the following information (in this order):

1. The value of the top-level `!pkd-context` attribute.
2. The value of the top-level `action` attribute.
3. The JSON serialization of the top-level `message` attribute.
   Serialization **MUST** use the canonical JSON encoding defined below.
4. The value of the top-level `recent-merkle-root` attribute.

For `Checkpoint`, which uses `message.to-validated-root` instead of a top-level `recent-merkle-root`, omit the fourth
piece and its field-name piece from the PAE input; the first three named pieces are unchanged. The standalone
`RevokeKeyThirdParty` format carries its signature inside its revocation token and does not use this construction.

To ensure domain separation, we will use [Pre-Authentication Encoding](#preauthencode)
function, with a tweak: We will insert the top-level key (`!pkd-context`, `action`, `message`, `recent-merkle-root`)
before each piece.

PAE inputs are octet strings. Field names and string values **MUST** be UTF-8 encoded before PAE; lengths count
octets, not Unicode characters. The example below uses strings as shorthand for their UTF-8 bytes.

For example, a Python function might look like this:

```python
def signPayload(secret_key, payload):
    pieces = [
        b'!pkd-context',
        payload['!pkd-context'],
        b'action',
        payload['action'],
        b'message',
        canonical_json(payload['message']),
    ]
    if payload['action'] != 'Checkpoint':
        pieces.extend([b'recent-merkle-root', payload['recent-merkle-root']])
    payloadToSign = preAuthEncode(pieces)
    return base64url(crypto_sign(secret_key, payloadToSign))
```

`canonical_json(value)` is the UTF-8 encoding produced by the
[JSON Canonicalization Scheme (RFC 8785)](https://www.rfc-editor.org/rfc/rfc8785.html).
Implementations **MUST** reject duplicate object names at every nesting level and invalid Unicode before 
canonicalization. A parser that silently discards duplicate names is insufficient.

Protocol-defined object names are ASCII, for which JCS ordering agrees with ASCII byte ordering. Extension-defined names
**MUST** also be ASCII.

Strings **MUST NOT** undergo Unicode normalization. Timestamps remain strings. The same canonicalization applies when
hashing a Protocol Message for the Transparency Log and serializing TOTP signature payloads. 

Whitespace and alternate JSON escape spellings on receipt do not change the canonical bytes.

The `!pkd-context` strings are intended to provide domain separation. 

Raw hashes and signatures without any domain separation in the direct scope of this specification are considered a 
security vulnerability. 

Raw hashes or signatures in the Merkle Tree, or in protocols built atop the Public Key Directory, are not considered
security vulnerabilities in our specification.

#### PreAuthEncode

In order to canonicalize multi-part inputs to a hash function or signature algorithm, we will use the strategy from
[PASETO's PAE()](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Common.md#pae-definition).

> [!IMPORTANT]
> **Security Property**: PAE encoding is injective: different inputs produce different outputs. This prevents signature
> confusion attacks with multipart messages where the attacker slides bits from one part to another and retains a valid
> signature for two distinct messages.

To implement PreAuthEncode(), you first need a LE64() function that accepts an unsigned 64-bit integer and returns an
octet sequence in little endian byte order. An example JavaScript function is included below:

```javascript
function LE64(n) {
    var str = '';
    for (var i = 0; i < 8; ++i) {
        if (i === 7) {
            // Clear the MSB for interoperability
            n &= 127;
        }
        str += String.fromCharCode(n & 255);
        n = n >>> 8;
    }
    return str;
}
```

The algorithm is as follows:

1. Append the LE64() of the number of pieces being encoded.
2. For each piece:
   1. Append the LE64() of the number of octets in this piece.
   2. Append the octet sequence of this piece.

For convenience, another example JavaScript function:

```javascript
function PAE(pieces) {
    if (!Array.isArray(pieces)) {
        throw TypeError('Expected an array.');
    }
    var count = pieces.length;
    var output = LE64(count);
    for (var i = 0; i < count; i++) {
        output += LE64(pieces[i].length);
        output += pieces[i];
    }
    return output;
}
```

### Key Identifiers

Every time an `AddKey` message is accepted by the Public Key Directory, the PKD will generate a 256-bit random unique
`key-id` for that public key. This value is not secret or sensitive in any way, and is only used to point to an existing
public key to reduce the number of keys the directory must try when verifying a signature.

Every message except revocations and the first `AddKey` for an Actor **SHOULD** include a `key-id` value.
Each `key-id` is encoded as an unpadded [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5).

The `key-id` attribute **MUST NOT** be an encoded representation of the public key. The motivation for this restriction
is to prevent accidental misuse (i.e., someone just decoding the public key from a message and trusting it blindly).

The `key-id` is not covered in the protocol messages being signed. Instead, it is a hint to the signature validation
software which public key to select when there is more than one option. Their values are totally arbitrary and, aside
from uniqueness, serve no other purpose. These directory-local hints are outside the state reconstructed by witnesses.
Replay identifies signing keys by their public bytes and signature validity.

### Revocation Tokens

A revocation token is a compact token that a user can issue at any time to revoke an existing public key. Its effects on active keys and auxiliary data are defined in [third-party revocation validation](#revokekeythirdparty-validation-steps).

Revocation tokens are [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5)-encoded strings in the
following format:

```
tmp := version || REVOCATION_CONSTANT || public_key 
revocation_token := base64url_encode(tmp || Sign(secret_key, tmp))
```

Where:
 * `version` is the version of the protocol being used (currently, `FediPKD1`).
 * `REVOCATION_CONSTANT` is a domain-separated constant for revoking an existing key. Its current value is
   the `0xFE` byte repeated 32 times followed by `revoke-public-key`.
 * `Sign(sk, m)` performs the digital signature algorithm corresponding to the current protocol version.
   (Currently, ML-DSA-44.)

These values **MAY** be encrypted and stored in case of emergency. There is no temporal or random component to the 
message format, so they can be issued at any time.

If you stumble upon another user's secret key, generating a revocation token should be straightforward.

Security researchers are encouraged to push revocation tokens whenever another person's secret key is compromised, and
said security researcher has deemed it necessary to do so to minimize harm.

### Auxiliary Data

The Public Key Directory will advertise a list of Auxiliary Extensions, which can be developed at a later time, that
define the types and formats of Auxiliary Data that will be accepted by a particular PKD server.

For example, a PKD Server may include `age-v1` in its list of Auxiliary Extensions, which in turn allows users to submit
`AddAuxData` and `RevokeAuxData` messages that include an [age v1](https://github.com/FiloSottile/age) public key.

The intent of Auxiliary Data is to allow developers to build their PKD extensions in order to integrate  with their own
systems without interfering with the normal operation of the PKD server. This also allows us to be stricter about our
cryptography primitive choices.

For example, if someone wanted to build a protocol that used `ssh-rsa` public keys, they can without us needing to
natively support RSA at all. They'll just need to shove them into Auxiliary Data.

#### Auxiliary Data Identifiers

Every Auxiliary Data will have a deterministic unique identifier based on the extension and the contents of the data.

It can be calculated as follows, using the `preAuthEncode` function from PASETO (PAE):

```python
def getAuxDataId(aux_type, data):
    return hmac_sha256(
        b'FediPKD1-Auxiliary-Data-IDKeyGen', # this key is a constant for v1 of this protocol specification
        PAE([
            b'aux_type',
            aux_type,
            b'data',
            data
        ])
    )
```

#### Requirements for Auxiliary Data Extensions

Being very strict about the format of the data accepted by a given extension is highly **RECOMMENDED**.

See [the relevant threat model entry](#attacker-submits-contraband-as-auxiliary-data).

### Message Attribute Shreddability

While the security benefits of a public immutable append-only ledger are enormous, some jurisdictions may rule that an
Actor ID is in scope of some legislation; e.g., the European Union's Right to be Forgotten (part of the GDPR). The
introduction of an append-only immutable data ledger raises a technical question: how can the directory honor an
erasure request without rewriting its history?

Using a totally anonymous look-up-table introduces the risk of mappings being rewritten on-the-fly by the Public Key 
Directory administrators. This is an unacceptable risk.

As a best-effort, good faith design decision, we will introduce the technical capability to "shred" Actor IDs and other
message attributes (which may contain usernames subject to an erasure request).

Consequently, we will add a layer of indirection to the underlying Message storage and Transparency Log integration, 
for handling sensitive attributes (e.g., Actor ID):

1. Every Message will have a unique 256-bit random key per sensitive attribute. These can be generated client-side or
   provided by the Public Key Directory, so long as the keys never repeat. The Public Key Directory will include a 
   key-generation API endpoint for generating 256-bit keys for this purpose.
2. Each attribute will be encrypted with the corresponding key from (1), using a committing authenticated encryption
   mode. The encryption steps are described in [a later section](#message-attribute-encryption-algorithm).

During insert, of an attribute clients will provide both an encrypted representation of the attributes value in 
`message.<attribute>`, and disclose the accompanying key in the `symmetric-keys.<attribute>` (outside of `message.`, 
and not covered by the signature).

When requesting data from the ledger, the Message will be returned as-is (i.e., ciphertext), along with the decrypted
Message (provided the key has not been shredded yet).

To ensure the link between the encrypted message and plaintext message is provable, clients will also generate and
publish a commitment of the plaintext. This prevents a server from serving the wrong plaintext alongside a given
ciphertext and fooling clients into believing it.

The keys are not included in the Transparency Log data, but stored alongside the record in a separate editable database.

The decrypted message is also not included in the Transparency Log data.

Erasing the attribute key removes the directory's ability to decrypt that field. The ciphertext and its public plaintext
commitment persist. Someone who already knows or can guess a candidate Actor ID can still check it against the 
commitment. See [Plaintext Commitment](#plaintext-commitment).

It's important to note that this is not a security feature, it's meant to eliminate a compliance obstacle.

Crypto-shredding and message attribute encryption are intended to allow the system to forget how to read a specific 
record while still maintaining an immutable history.

> Note: We considered using a zero-knowledge proof for this purpose, but couldn't justify the additional protocol
> complexity. For the curious, one of the authors of this specification 
> [blogged about this topic in depth](https://soatok.blog/2024/11/21/key-transparency-and-the-right-to-be-forgotten/).

It does not guarantee that other clients and servers did not persist the plaintext or the key necessary to comprehend
the contents of the deleted records, since we cannot control the behavior of client software.

### Timestamps

All timestamps must be a string representing a 64-bit UNIX Timestamp, encoded in base-10. For example, `"1724364843"`.

We choose strings here to allow implementations to parse it as a BigInt (or equivalent) in their respective programming
language without the JSON parser automatically losing precision for large values (e.g., larger than 2^{53} in
JavaScript).

Implementations **MUST NOT** truncate UNIX timestamps to 32 bits.

## Glossary

* **Actor ID**: The canonical HTTPS URL for a given ActivityPub user. When provided with `user@domain`, the Public Key
  Directory software (both client and server) **MUST** use WebFinger to obtain the correct URL for an Actor.
* **Instance**: A Fediverse server that one or more users has an account on.
* **Public Key Directory (PKD)**: The software we specify in this document (mostly server-side).
* **Transparency Log**: An append-only data structure that stores information in a `tlog-tiles` compatible format.
* **Protocol Message**: A JSON object that represents a specific action to be taken by the PKD.
* **Fediverse**: A collection of interconnected servers that use the ActivityPub protocol.

## Threat Model

In order to understand the security goals of this system, it is important to assess our assumptions, assets, actors, and
the risks; both the risks that this system is designed to mitigate and the ones it cannot.

### Assumptions

1.  The operating system's random number generator is secure.
2.  The hardware that our software is running on has not been tampered with to render its operation insecure.
3.  The elliptic curve discrete logarithm problem is computationally hard.
4.  The SHA-2 family of hash functions (SHA-256, SHA-384, SHA-512) are secure.
5.  HMAC, used with a SHA-2 family hash function, offers PRF security congruent to the size of the hash function.
6.  AES is a secure block cipher (which can be modeled as a secure permutation) that offers a security level congruent
    to the length of its key.
7.  ML-DSA-44 ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)) provides strong existential forgery under chosen
    message attack (SUF-CMA) security. 
    * EdDSA over Edwards25519 provides SUF-CMA security at a security level in excess of 120 bits; it is only used for
      [RFC 9421 HTTP Message Signatures](#json-rest-api).
8.  Argon2id is a secure, memory-hard password-based key derivation function.
9.  HKDF with HMAC and a SHA-2 family hash function, with a static salt and variable info parameters, provides KDF
    security (which is a stronger notion than PRF security that makes no assumptions about the distribution of IKM bits).
10. [HPKE (RFC 9180)](https://datatracker.ietf.org/doc/rfc9180/)--when instantiated with the
    [MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305](#hpke-cipher-suites)--provides IND-CCA2 security against adversaries
    not in possession of the decapsulation key.
11. AES in Counter Mode can be used to encrypt up to 2^{36} successive bytes under the same (key, initial counter),
    and the resulting ciphertext will be indistinguishable an encryption of NUL (`0x00`) bytes.
12. Merkle trees based on a secure hash function (assumption 4) provide a secure verifiable data structure.
13. HMAC and HKDF can be used to provide [key commitment for AEADs](https://eprint.iacr.org/2020/1153).
14. The Module-LWE problem is computationally hard (for ML-KEM-768, used within X-Wing).
15. MLKEM768-X25519 (a.k.a. X-Wing, from [draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/))
    provides IND-CCA2 security as a hybrid KEM combining ML-KEM-768 and X25519.

### Assets

1. JSON REST API, available over HTTPS.
2. ActivityPub integration.
3. Transparency Log integration.
4. Shreddable symmetric-key storage.
5. Local relational database.
6. Mapping of Actor IDs to associated data.
   * Public Keys
   * Auxiliary Data
7. ActivityPub instance software. (**Out of scope.**)
8. Client-side software. (**Out of scope.**)

### Actors

In this section, Actors does not refer specifically to ActivityPub Actors. Rather, they are placeholders for 
participants in our system. This includes legitimate users and various types of attackers. These actors' names are
defined in alphabetical order within each classification.

1. **Honest users** that wish to communicate. We will use four examples when discussing threats. 
   * **Alice** is a Fediverse user and instance administrator.
   * **Bob** is a Fediverse user hosted by Alice's instance.
   * **Carol** is a self-hosted Fediverse user who runs her own instance.
   * **Dave** is a Fediverse user on Richard's instance. (Richard is defined below.)
2. **Attackers** are motivated individuals that seek to damage or impair the normal operation of the system.
   * **Grace** is a government representative for a hostile nation-state that does not want citizens to have privacy.
   * **Harry** is a cyber-stalker that seeks to harass one or more of the honest users.
   * **Karen** is a Troy (defined below) that pretends to be a Eugene and goes directly to the legal system to cause
     operator distress.
   * **Mallory** wishes to replace one of the honest users' public keys with her own.
   * **Richard** is an instance administrator that wishes to eavesdrop on his users' private communications.
   * **Troy** is an Internet troll that wants to wreak havoc for the lulz.
   * **Xander** has exploited a vulnerability in a Fediverse instance server and wants to compromise private messages.
   * **Yvonne** has privileged access to a Public Key Directory server.
3. **Other Participants** do not fall into either of the previous attackers.
   * **Eugene** used to be an honest user, but now seeks to have the system forget he ever existed. When Eugene is
     secretly actually a Troy that escalates to the legal system early, we consider them Karen instead. 

### Risks

This section seeks to outline specific risks and whether they are prevented, mitigated, addressable, or open.

| Risk                                                                                                                                                                                                               | Status                  |
|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------|
| [Attackers seek to change history.](#attackers-seek-to-change-history)                                                                                                                                             | **Prevented by design** |                                                                        
| [Attackers seek to selectively censor historical records.](#attackers-seek-to-selectively-censor-historical-records)                                                                                               | Addressable             |
| [Attackers seek to replace public key mappings without altering the ledger.](#attackers-seek-to-replace-public-key-mappings-without-altering-the-ledger)                                                           | **Prevented by design** |
| [Attackers seek to leverage plaintext commitment to recover encrypted records whose keys were wiped.](#attackers-seek-to-leverage-plaintext-commitment-to-recover-encrypted-records-whose-keys-were-wiped)         | **Prevented by design** |
| [Instance administrator enrolls a public key on behalf of an un-enrolled user.](#instance-administrator-enrolls-a-public-key-on-behalf-of-an-un-enrolled-user)                                                     | _Open_                  |
| [Instance administrator attempts to enroll a new public key for a previously enrolled user.](#instance-administrator-attempts-to-enroll-a-new-public-key-for-a-previously-enrolled-user)                           | **Prevented by design** |
| [Instance administrator attempts to reset the public keys for a previously enrolled user.](#instance-administrator-attempts-to-reset-the-public-keys-for-a-previously-enrolled-user)                               | Addressable             |
| [Race condition between successful BurnDown and subsequent AddKey.](#race-condition-between-successful-burndown-and-subsequent-addkey)                                                                             | _Open_                  |
| [Hostile nation state demands their public key be added to an existing actor under a gag order.](#hostile-nation-state-demands-their-public-key-be-added-to-an-existing-actor-under-a-gag-order)                   | Mitigated               |
| [Hostile nation state seeks to abuse Right To Be Forgotten mechanisms to cover up an unlawful intrusion.](#hostile-nation-state-seeks-to-abuse-_right-to-be-forgotten_-mechanisms-to-cover-up-an-unlawful-intrusion) | _Open_ / Addressable    |
| [Instance administrator loses all their signing keys.](#instance-administrator-loses-all-their-signing-keys)                                                                                                       | Mitigated               |
| [Attacker sends spoofed messages on behalf of another server.](#attacker-sends-spoofed-messages-on-behalf-of-another-server)                                                                                       | **Prevented by design** |
| [Attacker sends spoofed messages from a compromised Fediverse server.](#attacker-sends-spoofed-messages-from-a-compromised-fediverse-server)                                                                       | Addressable             |
| [Cosmic ray causes a bit-flip on stored data or the result of a computation.](#cosmic-ray-causes-a-bit-flip-on-stored-data-or-the-result-of-a-computation)                                                         | _Open_                  |
| [Malicious instance administrator attempts to censor Fireproof messages to retain control.](#malicious-instance-administrator-attempts-to-censor-fireproof-messages-to-retain-control)                             | Mitigated               |
| [Malicious instance administrator also controls the Public Key Directory.](#malicious-instance-administrator-also-controls-the-public-key-directory)                                                               | _Open_                  |
| [Attacker uses a decoy Public Key Directory that publishes a dishonest history.](#attacker-uses-a-decoy-public-key-directory-that-publishes-a-dishonest-history)                                                   | _Open_                  |
| [Attacker submits contraband as auxiliary data.](#attacker-submits-contraband-as-auxiliary-data)                                                                                                                   | Addressable             |
| [Actor Confusion Between HTTP Message Signatures and Protocol Messages](#actor-confusion-between-http-message-signatures-and-protocol-messages)                                                                    | **Prevented by design** |
| [Timing Side-Channel Attacks](#timing-side-channel-attacks)                                                                                                                                                        | Addressable             |
| [Parallel Enrollment Race Conditions](#parallel-enrollment-race-conditions)                                                                                                                                        | Mitigated               |
| [Witness Collusion Attacks](#witness-collusion-attacks)                                                                                                                                                            | Addressable             |
| [DNS Rebinding Attacks](#dns-rebinding-attacks)                                                                                                                                                                    | Addressable             |
| [Cross-PKD Consistency Verification Attacks](#cross-pkd-consistency-verification-attacks)                                                                                                                          | Addressable             |
| [Attacks against the One-Time Password on BurnDown](#attacks-against-the-one-time-password-on-burndown)                                                                                                            | Mitigated               |
| [Permanent lockout via `RevokeKeyThirdParty` + `Fireproof` + hostile instance](#permanent-lockout-via-revokekeythirdparty--fireproof--hostile-instance)                                                            | Open                    |
| [An adversary with a cryptography-relevant quantum computer wants to forge protocol messages](#an-adversary-with-a-cryptography-relevant-quantum-computer-wants-to-forge-protocol-messages)                        | Addressable             |
| [Slander campaign against an instance and its administrators](#slander-campaign-against-an-instance-and-its-administrators)                                                                                        | _Open_                  |


Each status is defined as follows:

* **Prevented by design**: This risk is prevented (provided our assumptions above hold true) by our specification.
* **Mitigated**: This risk is not totally prevented, but its useful consequences for attackers are.
* **Addressable**: This risk can be mitigated, but requires another precondition to be true. If it's not true, then this
  risk is actually Open. The truth value of this precondition may vary from user to user.
* **Open**: This is a risk that we have not prevented.

#### Attackers seek to change history.

**Status**: Prevented by design.

Mallory seeks to replace one of the honest users' public keys with one she controls so that she can impersonate them
when talking to their friends.

She is thwarted from updating old records by the append-only nature of Merkle trees.

#### Attackers seek to selectively censor historical records.

**Status**: Addressable (can be mitigated; requires diligence).

There are two variants of this risk.

1. Eugene legitimately wishes to have his username and historical public keys wiped from public memory, and asserts his
   rights as a citizenship of a European Union Member State.
2. Harry or Troy seek to disable a legitimate user's ability to use end-to-end encryption by wiping their public keys
   from the ledger, thereby forcing them to communicate in plaintext until re-enrolled.

Eugene is not an attacker. Several design decisions were made to ensure Eugene's request to be forgotten is actually
possible to enforce in our system.

Maliciously attempting to censor historical records on behalf of another user is an attack that cannot be mitigated by
design. The operators of Public Key Database instances are responsible for ensuring _Right To Be Forgotten_ requests are
legitimate to prevent this sort of misbehavior.

#### Attackers seek to replace public key mappings without altering the ledger.

**Status**: Prevented by design.

Yvonne, who has privileged access to the Public Key Directory server, wants to replace the plaintext public key that a 
particular encrypted public key maps to. She wants to do this without altering history.

In one variant of the attack, she simply updates the plaintext value served by the server. In another, she tries to
replace the key used to decrypt the ciphertext with another key.

In both instances, she is defeated by the [plaintext commitment](#plaintext-commitment), and the fact that the attribute
encryption protocol is key-committing.

#### Attackers seek to leverage plaintext commitment to recover encrypted records whose keys were wiped.

**Status**: Mitigated by design; the cost depends on the number of candidate plaintexts.

At some point in the past, Eugene requested his data be removed from the ledger, and his request was honored by 
[erasing the key](#encrypting-message-attributes-to-enable-crypto-shredding).

Later, Troy decides to attempt to recover the plaintext to undermine the privacy that many Eugenes enjoy by using the 
plaintext commitment to brute force the corresponding plaintext values. Troy's goal is to troll the Public Key Directory
by convincing regulators that the _Right To Be Forgotten_ request has not been faithfully fulfilled.

The cost depends on the number of candidates. A single known Actor ID requires one commitment calculation per
record. Each plaintext commitment is defined as a combination of [a "recent" Merkle root](#recent-merkle-root-included-in-plaintext-commitments),
the attribute name, and the plaintext attribute value. This is then hashed with Argon2id, a password hashing function.

For example, in order to guess 1 million possible plaintext values per second, Troy would need the computational 
resources to fill 16 terabytes of memory per second. Due to the use of the Merkle root in determining a salt, as well as
the plaintext, this attack doesn't parallelize well for many Eugenes.

#### Instance administrator enrolls a public key on behalf of an un-enrolled user.

**Status**: Open (but somewhat addressable).

Richard wants to prevent Dave from using end-to-end encryption. To do this, he signs an `AddKey` protocol message on his
behalf before he has an opportunity to enroll his own public key.

This attack always succeeds. This risk must be acceptable.

Dave has remediation options available to him. There is an immutable public record indicating that Richard misbehaved.
Dave can move to another Fediverse host that isn't malicious. Dave can seek legal or social redress for Richard's 
misbehavior, equipped with evidence that Richard cannot censor.

#### Instance administrator attempts to enroll a new public key for a previously enrolled user.

**Status**: Prevented by design.

If a user has an existing public key enrolled in the protocol, the instance administrator cannot issue a self-signed
`AddKey` message. These messages must be signed by a currently-trusted public key.

There is an exception to this rule: [BurnDown](#burndown), which is a break-glass feature for honest instance 
administrators to use to help users start over if they lose all their secret keys. BurnDown can be prevented by the
[Fireproof](#fireproof) protocol message. This is discussed in great detail in the 
[Security Considerations](#revocation-and-account-recovery).

#### Instance administrator attempts to reset the public keys for a previously enrolled user.

**Status**: Addressable.

Richard issues a malicious `BurnDown` for Dave. This only succeeds if Dave's account is not [Fireproof](#fireproof).

#### Race condition between successful BurnDown and subsequent AddKey.

**Status**: Open.

After a successful `BurnDown`, the user's set of public keys is empty, which means the system will tolerate a
self-signed `AddKey` protocol message from the user's instance.

This is an acceptable risk, as it's congruent to [un-enrolled users](#instance-administrator-enrolls-a-public-key-on-behalf-of-an-un-enrolled-user).

Instances that opt to disable BurnDown are not affected by this risk.

#### Hostile nation state demands their public key be added to an existing actor under a gag order.

**Status**: Mitigated. One variant is prevented by design, the other is addressable.

Grace uses the power of the state to demand Alice insert a chosen public key into Bob's account, so that they can
intrude on Bob's end-to-end encrypted communications, with some law enforcement justification, accompanied by a strict
gag order to not reveal the government's order. 

Since Bob is currently enrolled in the protocol, Alice cannot comply with this order.

If Bob is not Fireproof, there is a possibility for Alice to issue a BurnDown and then issue an AddKey for Bob on behalf
of Grace. However, this will create immutable evidence of this intrusion, which is incompatible with gag orders.

#### Hostile nation state seeks to abuse _Right To Be Forgotten_ mechanisms to cover up an unlawful intrusion.

**Status**: Open / Addressable.

Grace instructs Mallory to perform an active attack against a user, then submits a _Right To Be Forgotten_ request to
the Public Key Directory to destroy evidence of their human rights violation. For example, Grace instructs Alice to
launch a [BurnDown then AddKey](#race-condition-between-successful-burndown-and-subsequent-addkey) against Bob, then
uses social engineering to gain access to Bob's friends to spy on their activity.

If Yvonne cooperates, Grace can conceal the affected plaintext. A [BurnDown](#burndown) remains visible in the log.

However, it is not without risk: [BurnDowns](#burndown) are meant to be noisy, rare Protocol Messages that should
trigger immediate skepticism for all parties involved. Although they have some legitimate use (i.e., if a user loses
access to all their secret keys and devices), they should set off alarm bells for anyone using the Public Key Directory.

To address this risk, any software building E2EE on top of the Public Key Directory **MUST** immediately demote the
trust status of any participants that receive a successful BurnDown. At minimum, this means requiring any higher-level
validation be performed again (e.g., safety number comparison) as if chatting with a stranger.

Obviously, if Grace is unable to enlist Yvonne, and cannot convince the Public Key Directory operator that the _Right 
To Be Forgotten_ request is legitimate, then Grace's cover-up will not succeed. However, requiring legal acumen to 
prevent misbehavior is a poor mechanism, so we consider this risk "Open" in this case.

#### Instance administrator loses all their signing keys.

**Status**: Mitigated.

Carol, who self-hosts her Fediverse account, loses all of her signing keys, and wants to issue a BurnDown.

This actually isn't a risk, but rather, an operational issue that might come up eventually. We do, however, consider it
an Availability concern, which still needs to be addressed by any Threat Model.

The Public Key Directory doesn't know (or care) who's an administrator or not. 

**Authorization is the responsibility of your Fediverse server, not the Public Key Directory.** Although we designate 
"operator" in the BurnDown message, that's just to distinguish who signed the request versus which Actor the request is 
for.

When this happens, Carol can `AddKey` a new account, push a `BurnDown` for her original account, then push an `AddKey`
for her new account, using the new account as the "operator" role in her Protocol Messages. Then, if she wishes, issue a
`BurnDown` for her temporary account.

The availability risk to self-hosters that lost all their keys is only present if their previous account is Fireproof.

#### Attacker sends spoofed messages on behalf of another server.

**Status**: Prevented by design.

Mallory wants to send a `BurnDown` then `AddKey` to the Public Key Directory to impersonate Bob. To do this, she 
pretends to be Alice's Fediverse instance and signs messages, using HTTP Signatures, with a bogus asymmetric keypair.

Without further privileges, this attack fails. The Public Key Directory server will asynchronously fetch the Public Key
to validate an HTTP Signature rather than trusting attacker-controlled data. Unless you can compromise the host instance
in order to replace the server's public key, you cannot spoof these messages.

But that does lead into another risk:

#### Attacker sends spoofed messages from a compromised Fediverse server.

**Status**: Addressable (but Prevented by Design if Fireproof).

This is a variant of [the previous threat](#attacker-sends-spoofed-messages-on-behalf-of-another-server), but Mallory
has managed to compromise the server in some way; either through a direct software (or hardware) compromise, or a DNS 
hijack and issuing a new TLS certificate for her fake Fediverse server.

As the specification is currently written, whether this attack succeeds depends on whether the administrators have 
enabled TOTP challenge-response authentication with the Fediverse server. If they have, Mallory cannot succeed without
also obtaining a valid, unused one-time password, for example by compromising an administrator's device.

However, Mallory would be obligated to create immutable evidence of her intrusion that she cannot wipe without 
Yvonne's assistance. See also, [abusing _Right to Be Forgotten_ mechanisms to cover-up intrusions](#hostile-nation-state-seeks-to-abuse-_right-to-be-forgotten_-mechanisms-to-cover-up-an-unlawful-intrusion).

[Fireproof](#fireproof) prevents the reset. While the Actor has an active key, adding a replacement key also
requires a signature from an active key. The Fediverse instance **MUST NOT** possess the user's secret key.
Instance compromise and DNS hijacking remain risks wherever the protocol relies on instance authorization.

There may be future mechanisms we can use to prevent compromised servers or DNS hijacks from successfully sending 
Protocol Messages to the Public Key Directory, but for now we're leaving this risk Open.

#### Cosmic ray causes a bit-flip on stored data or the result of a computation.

**Status**: Open.

There is no specific threat actor here (although Mallory may apply). Instead, this is caused by nature.
[This has happened to Certificate Transparency logs before](https://web.archive.org/web/20231101000000*/https://groups.google.com/a/chromium.org/g/ct-policy/c/S17_j-WJ6dI).

Random errors can occur in many places:

* A computation being performed
* Data stored in RAM
* Data stored on disk

To mitigate this risk, participants in this network (users and Fediverse Servers) **SHOULD** send Protocol Messages to 
multiple Public Key Directory servers and, in turn, poll multiple servers. Clients **SHOULD** additionally be configured
to require a quorum before trusting its responses.

#### Malicious instance administrator attempts to censor Fireproof messages to retain control.

**Status**: Mitigated.

Richard wants to ensure Dave's account is never [Fireproof](#fireproof), because he wants the ability to issue a 
BurnDown on Dave's behalf at a moment's notice. To that end, his server software is modified to silently drop any 
Protocol Messages sent from any user if the action is set to Fireproof.

Dave can configure his client software to [always use Protocol Message Encryption](#encryption-of-protocol-messages).
This ensures that Richard cannot inspect and selectively censor Dave's Protocol Messages. He must choose an 
all-or-nothing approach to which Protocol Messages are passed onto the Public Key Directory.

For this reason, users **SHOULD** encrypt all of their Protocol Messages, not just `Fireproof` messages. 
It is further **RECOMMENDED** for client software to make this encryption the default behavior.

#### Malicious instance administrator also controls the Public Key Directory.

**Status**: Open.

Richard not only hosts Dave's account, but also controls the Public Key Directory used by the local constellation of
Fediverse servers. Richard plans to use his privileged access to selectively reject Fireproof messages, lie about the
history of the transparency log, etc.

To address dishonest logs, users can rely on witness co-signatures (part of the Transparency Log protocol) 
to ensure that history is unchanged between different perspectives. This aspect is addressable.

Malicious, selective rejection of protocol messages cannot be addressed by construction. Instead, the independence of
Public Key Directory operators from Fediverse instance administrators should be maintained. As this is a social 
mechanism, not a technological one, we consider this risk to remain open.

#### Attacker uses a decoy Public Key Directory that publishes a dishonest history.

**Status**: Open.

There exist multiple Public Key Directories, one controlled by an attacker, and their history disagrees. How does a user
(or, as the case may be, the tools on behalf of the user) decide which directory is canonical?

This is related to [malicious Public Key Directories](#malicious-instance-administrator-also-controls-the-public-key-directory).

If every Fediverse instance also has an integrated PKD, rather than relying on a third party (which is what we recommend
in the [Architecture](Architecture.md) document), this risk is more likely to manifest in the real world.

Having few independent Public Key Directories, rather than 1:1 for instances, makes this risk addressable. However, that
is a social mechanism, not a technological one.

#### Attacker submits contraband as auxiliary data.

**Status**: Addressable.

Consider a Public Key Directory which enables arbitrary, unformatted data to be published to the PKD by users. One day,
Troy submits [CSAM](https://www.inhope.org/EN/articles/what-is-csam) to the ledger, then notifies law enforcement of
this material being published on the Public Key Directory instance.

To prevent this risk, extensions **SHOULD** be strict about the data they accept.

Failing that, instance operators can use the [message content shredability](#message-attribute-shreddability) mechanism
to wipe unwanted illegal material from their records by wiping the decryption key for that record.

#### Actor Confusion Between HTTP Message Signatures and Protocol Messages

**Status**: Prevented by design.

Mallory sends an HPKE-encrypted message with a valid HTTP Message Signature for their account, but the message contains 
a message for Bob.

When verifying a message for Bob, the server will fetch all of Bob's public keys and check the signature. If Mallory 
does not know Bob's secret key, she cannot produce a valid signature for a malicious Protocol Message for Bob. This is
sufficient mitigation for most use cases.

Since v0.3.0, there is an additional explicit check required to strictly compare the canonicalized Actor from the HTTP
Message Signature with the canonicalized Actor from the Protocol Message. If this doesn't match, the Protocol Message is
discarded.

#### Sharing Accounts

It is possible that a group of users wants to share one Fediverse account. For example if they are part of an 
organization which wants to receive encrypted messages, but share the work between the group (e.g., a whistleblower
hotline).

For the following we assume the smallest possible group of Bob and Troy, but all scenarios will affect larger groups, 
but they require just a single Troy. While this would not affect the groups ability to use the Fediverse account and 
accessing the Fediverse server, it sabotages all interactions where the key is used (E.g. reading e2ee messages.)

##### Sharing an account by sharing the secret key

**Status:** Open / out of scope

If Bob and Troy share an account by sharing a secret key, Troy can replace that key with his own, by send one `AddKey`
message to insert a new key only know to Troy and sending a `RevokeKey` message which removes the shared key.

Further can Troy send a `Fireproof` message for the shared account and by doing so make it impossible for Bob to regain
the identity through instance-assisted recovery.

##### Shared accounts by adding two keys

**Status:** Open / out of scope

Bob and Troy share one Actor ID, but each controls a separate key. Troy can sign a `RevokeKey` message with his own
key to revoke Bob's key. Troy can then send a `Fireproof` message to prevent the instance operator from using
`BurnDown` to help Bob recover the identity.

#### Timing Side-Channel Attacks

**Status**: Addressable.

Mallory attempts to infer information about secret values (e.g., TOTP codes, revocation tokens) by measuring the time
taken by cryptographic operations or comparisons.

To address this risk, implementations **MUST** use constant-time comparison functions (e.g., `hash_equals()` in PHP,
`crypto.timingSafeEqual()` in Node.js, `hmac.compare_digest()` in Python) for all security-sensitive comparisons.
Cryptographic libraries used by PKD implementations **SHOULD** be verified to provide constant-time operations for
signature verification and decryption.

#### Parallel Enrollment Race Conditions

**Status**: Mitigated.

Mallory attempts to race two `AddKey` messages for the same un-enrolled Actor, hoping both will be accepted as
self-signed initial enrollments.

This is mitigated by the append-only nature of the Merkle tree and sequential message processing. Once the first
`AddKey` is committed to the tree, the Actor is no longer un-enrolled, and subsequent self-signed `AddKey` messages
**MUST** be rejected. Implementations **MUST** ensure atomic processing of Protocol Messages to prevent TOCTOU
(time-of-check-time-of-use) vulnerabilities.

#### Witness Collusion Attacks

**Status**: Addressable.

Multiple witnesses collude with a malicious PKD operator to present inconsistent views of the Merkle tree to different
users, enabling targeted key substitution attacks that evade detection.

This risk is addressable through:

* Requiring a minimum number of independent witnesses (see [Witness Co-Signing](#witness-co-signing))
* Ensuring witnesses are operated by independent organizations across different jurisdictions
* Client-side configuration of witness quorum thresholds
* Periodic third-party audits of witness independence

Let `n` be the number of distinct witnesses in a fixed trusted witness set, `k` the maximum number that may collude,
and `q` the required number of distinct witness signatures. Requiring at least one honest signer needs `q > k`.
Preventing two accepted conflicting histories through honest quorum intersection needs `2q > n + k`.
An honest witness **MUST** persist its last validated (log URL, size, root) and sign only a head that equals or
extends it. This applies across restarts. Availability despite `k` witnesses withholding signatures additionally needs
`q <= n - k`. These conditions are different guarantees; merely increasing the advertised witness count does not
establish them. They assume a common trusted witness set, rather than independently chosen or attacker-provided sets.

#### DNS Rebinding Attacks

**Status**: Addressable.

Mallory hosts a malicious website that exploits DNS rebinding to make requests to a PKD server from within a victim's
browser, potentially bypassing same-origin protections or exploiting internal network access.

To address this risk:

* PKD servers **MUST** validate the `Host` header against an allow-list of expected hostnames
* PKD servers **SHOULD** reject requests with IP addresses in the `Host` header
* PKD servers **MAY** implement additional protections such as requiring authentication for sensitive operations

Additionally, valid HTTP responses from the PKD servers are always signed with an HTTP Message Signature.

#### Cross-PKD Consistency Verification Attacks

**Status**: Addressable.

When users rely on multiple PKDs (either through federation or replicas), Mallory attempts to exploit inconsistencies
between PKD views to present different public keys to different parties.

This is addressable through the [Checkpoint](#checkpoint) mechanism, which cross-commits Merkle roots between PKDs.
Clients that query multiple PKDs **SHOULD** verify that Checkpoint messages exist linking the PKDs' histories and that
the Merkle roots are consistent with recent Checkpoints.

For high-security use cases, clients **MAY** require that all queried PKDs have mutually consistent Checkpoint histories
before trusting any public key mappings.

#### Attacks against the One-Time Password on BurnDown

**Status**: Mitigated. 

The One-Time Password security measure is a defense-in-depth to prevent a compromised instance (Fediverse host server) 
from being able to issue BurnDown protocol messages if the attacker is not able to further compromise the 
administrators' secret keys. Since these one-time passwords are derived from a shared secret known only to the moderator
team, compromising the server should not permit an attacker to issue a BurnDown. However, a sophisticated attacker may
try some further attacks that we consider in this section of the threat model.

First, an attacker may try to brute force a valid one-time password. This is partially mitigated by the fact that our
specified OTP configuration requires [8-digit one-time passphrases with a valid window size of 30 seconds](#totp-configuration).
This gives a search space of 100,000,000 codes to select from. But more importantly is [rate-limiting with exponential back-off](#rate-limiting-bad-requests).

Another concern that may arise is an attacker squatting on the server to wait for a valid OTP to be sent so they may
replay it for their intended victims. However, this is partially mitigated because OTP codes may only be used once.

> [!NOTE]
> In this threat, we consider [**Xander**](#actors) as the attacker. If **Xander** and **Yvonne** are in cahoots, the
> mitigations do not apply, and auditors can observe the resulting reset. The log omits TOTP enrollment and verification
> evidence, so auditors cannot establish whether the PKD enforced an enrolled OTP.
>
> It is important that the Public Key Directory operators (Yvonne) and Fediverse instance operators (Alice, Carol, and
> Richard) be disinterested parties.

#### Permanent lockout via `RevokeKeyThirdParty` + `Fireproof` + hostile instance

**Status**: Open.

Suppose Dave ([defined above](#actors)) is an honest user on Richard's instance with a public key enrolled with 
Fireproof enabled. Suppose Dave has a \[cyber-\]stalker, Henry, that obtains David's secret key (e.g., by compromising
Dave's device).

Henry can then generate a revocation for the pilfered secret key, issue a `RevokeKeyThirdParty` to revoke Dave's public
key. This requires no HTTP Message Signature and no instance involvement, as the `RevokeKeyThirdParty` mechanism is
intended for independent third-party security researchers to disarm compromised credentials.

At this point, Dave's set of trusted keys is now empty. Fireproof status is preserved, but there are no acceptable 
keys for Dave. At this point, the colluding malicious duo (Henry and Richard) has two options available to them:

1. As specified by `AddKey`, revocation of the last active key permits a fresh self-signed enrollment. They can
   therefore enroll a new attacker-controlled key through the hostile instance, allowing Dave to be impersonated.
   Preserving Fireproof status does not prevent this: Fireproof only prevents `BurnDown`.
2. Richard may silently refuse to sign/forward protocol messages from Dave, thereby
   locking him out of the Public Key Directory.

This is a contrived scenario, but it is considered an open risk: If you compromise one of a user's secret keys, you are
assumed to have the same level of access as the legitimate user, and therefore it's game over. The extra twist of a
malicious instance admin colluding with the attacker adds a bit of nuisance potential, but once the secret keys were
obtained by Henry, the PKD protocol cannot protect Dave any longer.

Fediverse users should address this through social trust mechanisms (discouraging Richards from being trusted, providing
regular users ways to audit and complain about abuse, etc.) rather than a purely technical solution.

#### An adversary with a cryptography-relevant quantum computer wants to forge protocol messages

**Status**: Addressable.

This one is mostly mitigated, but with caveats.

Since version 0.8.0 of this specification, the Public Key Directory uses ML-DSA-44 which is secure even against quantum
adversaries. Additionally, we use ML-KEM-768 and X-Wing (which combines ML-KEM-768 and X25519) as HPKE KEMs for 
encrypting protocol messages such that the instance processing messages cannot read their contents.

HTTP Message Signatures still permit Ed25519 for compatibility with existing ActivityPub implementations, as well as
ML-DSA-44 through the [C2SP post-quantum HTTP Message Signatures profile](https://c2sp.org/httpsig-pq), which defines 
`ml-dsa-44` for RFC 9421 without changing the signature-base construction.

Instances and Public Key Directories **SHOULD** use ML-DSA-44 for HTTP Message Signatures when both sides support it.
They **MAY** send both an Ed25519 signature and an ML-DSA-44 signature on the same HTTP message during migration.
Ed25519-only HTTP Message Signatures remain a compatibility concession and do not provide post-quantum authentication
for the transport-level Actor-to-Directory hop.

#### Slander campaign against an instance and its administrators

**Status**: Open

Troy, Grace and friends (or bots) want to discredit Alice and her instance.
They create accounts on Alice's instance and send an `AddKey` message via her instance.
But they never use or advertise the added keys.
After a while Grace publicly claims that a key was falsely added in her name.
Troy shortly after comes out with a similar claim and all of their friends as well.

Alice cannot prove that the keys originated from any of them, so this is Alice's word against theirs.
This can erode the trust of Alice's user base and might convince them to migrate to another instance.

This attack can not be prevented by design as long as "[Instance administrator enrolls a public key on behalf of an un-enrolled user.](#instance-administrator-enrolls-a-public-key-on-behalf-of-an-un-enrolled-user)"
is possible. But such a scenario cannot happen regularly without being suspicious.

Troy's motivation might be to just annoy Alice once and to discredit her.
Grace could use this to guide a specific user or group of users onto her instance, especially if it is combined with a pro Grace campaign.

Alice could try to mitigate this by asking users who have not send an `AddKey` to regularly check if a key was added in their name.
This tries to push the responsibility on to the users, but this might not be very effective.
Troy and Grace can always push back on this and ask why it should be their responsibility, since they did not want this feature.

Alice could alternatively mandate that all users have to send an `AddKey` and that the users should verify the added 
key. This is a single action for each user and while that key is the only active key, adding another requires a 
signature from it. Users who have added and verified their key then have a known starting point for checking later 
changes.

## Protocol Messages

This section outlines the different message types that will be passed from the Fediverse Server to the Public Key
Directory server with an HTTP Message Signature.

Each protocol message will be a UTF-8 encoded JSON string. Dictionary keys **MUST** be unique within the same level.
Dictionary keys **SHOULD** be sorted. Participants **MAY** use whitespace, but it is not required or recommended.

Most protocol messages will consist of the same structure. Each Protocol Message is formally defined in subsequent
subsections of this document:

```json5
{
  /* The version number used in !pkd-context may change in the future: */
  "!pkd-context": "https://github.com/fedi-e2ee/public-key-directory/v1",
  /* The action, such as AddKey or RevokeKey, goes here: */
  "action": "",
  // key-id sometimes goes here
  "message": {
    /* 
    The actual message contents required for the specific action goes here.
    Its contents may vary from action to action.
    */
  },
  /* A recent Merkle root (if applicable) for a previous message: */
  "recent-merkle-root": "", 
  /* A signature calculated over "!pkd-context", "action", "recent-merkle-root", and "message": */
  "signature": "",
  "symmetric-keys": {
    /* These are used to decrypt attributes in the "message" object. They are not signed.
     * This feature also only exists for compliance purposes, not to accomplish security goals.
     * These are disclosed to the server, but not echoed to clients. Instead, plaintext will be served back. */
  }
}
```

Some protocol messages **SHOULD** also include a top level `"key-id"` attribute, which will help implementations select
one of many public keys to validate the signature. If no `key-id` is provided, each valid public key **MAY** be tried.

The following subsections each describe a different Protocol Message type.

These Protocol Message types are generated client-side and **MUST** be
[encrypted with HPKE](#protocol-message-encryption) before being sent to the Fediverse Server that provides the HTTP
Message Signature if the client is properly authenticated.

* [`AddKey`](#addkey): Add a new public key for a given Actor
* [`RevokeKey`](#revokekey): Revoke a public key
* [`RevokeKeyThirdParty`](#revokekeythirdparty): A mechanism for independent third parties to revoke compromised keys
* [`MoveIdentity`](#moveidentity): Move all existing public keys and auxiliary data to a new Actor ID.
* [`BurnDown`](#burndown): A mechanism for account recovery.
* [`Fireproof`](#fireproof): Opt out of `BurnDown`.
* [`UndoFireproof`](#undofireproof): Opt back into `BurnDown`.
* [`AddAuxData`](#addauxdata): Add auxiliary data (e.g. public keys for other protocols).
* [`RevokeAuxData`](#revokeauxdata): Revoke auxiliary data.

There are additionally three [special case Protocol message types](#special-protocol-messages) which deviate from the
norm:

* [`RevokeKeyThirdParty`](#revokekeythirdparty): A mechanism for independent third parties to revoke compromised keys
* [`BurnDown`](#burndown): A mechanism for account recovery.
* [`Checkpoint`](#checkpoint): Allows one PKD to commit their Merkle root to a peer PKD instance.

### AddKey

An `AddKey` message associated with an Actor is intended to associate a new Public Key to this actor.

The first `AddKey` for any given Actor **MUST** be self-signed by the same public key being added. While that Actor has
active keys, every subsequent `AddKey` must be signed by an existing, non-revoked public key.

Self-signing is not permitted for any `AddKey` while a valid public key exists for this user. A successful `BurnDown`,
or `RevokeKeyThirdParty` of their last public key, permits another self-signed `AddKey`. The old Actor ID may also
enroll again after a successful [MoveIdentity](#moveidentity).

The first `AddKey` will not have a `key-id` outside of the message.  Every subsequent `AddKey` for a given Actor 
**SHOULD** have a `key-id`.

All `AddKey` messages for a given actor must be sent from the actor's Fediverse Server, which **MUST** support HTTP 
Signatures.

#### AddKey Attributes

* `action` -- **string (Action Type)** (required): Must be set to `AddKey`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user. Encrypted.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
  * `public-key` -- **string (Public Key)** (required): The [encoded public key](#public-key-encoding). Encrypted.
* `key-id` -- **string (Key Identifier)** (optional): See [Key Identifiers](#key-identifiers)
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
  * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.
  * `public-key` -- **string (Cryptography key)** (required): The key used to encrypt `message.public-key`.

#### AddKey Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `AddKey` message are as follows:

1. Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an
   error status.
2. Using `symmetric-keys.public-key`, decrypt `message.public-key`. If the decryption fails, return an error status.
3. Verify that the authenticated ActivityPub actor equals the decrypted Actor ID. If not, reject.
4. If the Actor has no active public keys, verify the Protocol Message signature using the public key being added.
   If it is invalid, reject. Otherwise proceed directly to step 7; do not search for an existing signing key.
5. Otherwise, if `key-id` is provided, select the matching active public key belonging to this Actor. If none
   exists, reject. Verify the Protocol Message signature using that key; if invalid, reject.
6. If the Actor has active keys and `key-id` is absent, try its active public keys until a Protocol Message
   signature verifies. If none verifies, reject.
7. Reject a public key with a directory-wide third-party revocation marker, including during self-signed enrollment.
   Also reject keys already active or previously revoked for this Actor.
8. Accept the message and add the key. Validation and insertion **MUST** be serialized atomically with other
   state transitions for this Actor and global revocations of this key.

### RevokeKey

A `RevokeKey` message marks an existing public key as untrusted. There is no undo operation for public key revocation.
`RevokeKey` is but one mechanism for public key revocation, intended to be used by the Actor that normally possesses the
key.

Attempting to issue a `RevokeKey` **MUST** fail unless there is another public key associated with this Actor. The key
used to sign the `RevokeKey` cannot be the same as the key being revoked.

> [!IMPORTANT]
> **Protocol Invariant**: Implementations **MUST** enforce that at least one valid (non-revoked) public key remains
> after a `RevokeKey` operation. Revoking the last key would permanently lock out the Actor, making the account
> unrecoverable except via [BurnDown](#burndown) (if not [Fireproof](#fireproof)). The PKD **MUST** reject any
> `RevokeKey` message that would leave an Actor with zero valid keys.

See [BurnDown](#burndown) for clearing all keys and starting over (unless [Fireproof](#fireproof) is currently enabled).

#### RevokeKey Attributes

* `action` -- **string (Action Type)** (required): Must be set to `RevokeKey`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user. Encrypted.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
  * `public-key` -- **string (Public Key)** (required): The [encoded public key](#public-key-encoding). Encrypted.
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
  * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.
  * `public-key` -- **string (Cryptography key)** (required): The key used to encrypt `message.public-key`.

#### RevokeKey Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `RevokeKey` message are as follows:

1. Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an 
   error status.
2. Using `symmetric-keys.public-key`, decrypt `message.public-key`. If the decryption fails, return an error status.
3. If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
4. Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals `message.actor`
   from the Protocol Message. If they are not identical, return an error status.
5. If the `key-id` is provided, select this public key for the given Actor and proceed to step 7. If there is no public
   key for this Actor with a matching `key-id`, return an error status.
6. If a `key-id` was not provided, perform step 7 for each valid and trusted public key for this Actor until one
   succeeds. If none of them do, return an error status.
7. Validate the message signature for the given public key. Reject unless the signing key is active for this Actor
   and differs from the public key being revoked.
8. Reject unless the target public key is active for this Actor and at least one other active public key will remain.
9. If all checks succeed, revoke the target key. The checks and state transition **MUST** be atomic with respect to
   all other changes to this Actor, including concurrent revocations.

### MoveIdentity

This moves all the mappings from the old Actor ID to the new Actor ID. The move applies within one PKD.
Each PKD maintaining the source identity processes the move independently. Acceptance at one PKD does not imply
acceptance at another.

On acceptance, implementations **MUST** atomically transfer the active keys, active auxiliary data, and current
Fireproof status to the destination, preserving key IDs and revocation history. The old Actor ID then has no
active mappings and can enroll again under the ordinary [`AddKey`](#addkey) rules. The log retains the original
records and the move. Global third-party key revocation still applies to moved keys.

The message **MUST** be signed by a valid secret key for the `old-actor`, whereas the HTTP Signature **MUST** come from
the new Fediverse Server instance. This grants users the ability to move their identity to a new instance, provided they
can successfully authenticate to the new instance.

> [!IMPORTANT]
> **Dual Signature Requirement**: `MoveIdentity` requires two independent signatures for authorization:
> 1. **Protocol Signature**: From a valid public key associated with `old-actor` (proves control of the old identity)
> 2. **HTTP Signature**: From the new Fediverse server hosting `new-actor` (proves authentication to new instance)
>
> Implementations **MUST** verify both signatures independently. The protocol signature uses [PAE-based message
> signing](#protocol-signatures), while the HTTP signature follows ActivityPub conventions. These signatures serve
> different purposes and **MUST NOT** be conflated or allow one to substitute for the other. Failure to enforce both
> signatures enables identity theft where an attacker with control of either the old or new instance (but not both)
> could hijack the identity migration.

The PKD **MUST** reject a move to the same Actor ID or to a destination that already has keys, auxiliary data, Fireproof
enabled, or revocation state of its own. These checks **MUST** occur in the same transaction as the transfer. A past 
move away from the destination does not by itself prevent a move back.

#### MoveIdentity Attributes

* `action` -- **string (Action Type)** (required): Must be set to `MoveIdentity`.
* `message` -- **map**
  * `old-actor` -- **string (Actor ID)** (required): Who is being moved. Encrypted.
  * `new-actor` -- **string (Actor ID)** (required): Their new Actor ID. Encrypted.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
  * `old-actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.old-actor`.
  * `new-actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.new-actor`.

#### MoveIdentity Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `MoveIdentity` message are as follows:

1. Using `symmetric-keys.old-actor`, decrypt `message.old-actor` to obtain the Old Actor ID. If the decryption fails,
   return an error status.
2. Using `symmetric-keys.new-actor`, decrypt `message.new-actor` to obtain the New Actor ID. If the decryption fails,
   return an error status.
3. If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.old-actor`,
   abort.
4. Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals 
   `message.new-actor` from the Protocol Message. If they are not identical, return an error status.
5. If the `key-id` is provided, select this public key for the Old Actor and proceed to step 7. If there is no public
   key for this Actor with a matching `key-id`, return an error status.
6. If a `key-id` was not provided, perform step 7 for each valid and trusted public key for this Actor until one
   succeeds. If none of them do, return an error status.
7. Validate the message signature for the given public key.
8. If the signature is valid in step 7, process the message.

The verification logic above was designed to adhere to these constraints: 

* At a protocol message level, MoveIdentity is always signed by the `old-actor` being moved.
  * Without a valid Protocol Message signature from the old actor, the authenticity chain is broken.
* At the HTTP Message Signature level (ActivityPub), the MoveIdentity is always signed by the new actor receiving the
  old identity's public keys and auxiliary data.
  * Without a valid HTTP Message Signature from the new actor, you could use MoveIdentity to impersonate strangers that
    are not enrolled in the protocol.

In a scenario where your old Fediverse instance is unrecoverable, you can still sign protocol messages offline and pass 
them to your new instance in order to issue a MoveIdentity. (Without first issuing a MoveIdentity message, the others
will fail to validate.)

### Fireproof

Where `BurnDown` resets the state for a given Actor to allow account recovery, `Fireproof` opts out of this recovery
mechanism entirely. See [the relevant Security Considerations section](#revocation-and-account-recovery).

Like other ordinary Protocol Messages, this message **MUST** pass through the Fediverse server with a valid HTTP
Message Signature. Only `RevokeKeyThirdParty` bypasses that requirement.

BurnDown support is optional. Public Key Directory servers will announce its support via [the /api/info](#get-apiinfo)
endpoint.

`Fireproof` is only intended to prevent `BurnDown` (which the instance hosting the Actor may perform without a valid
signature from the same Actor). It does not prevent users from having no valid public keys (i.e., if someone issues a
`RevokeKeyThirdParty` against their only trusted public key.)

If the user is already in Fireproof status, this message is rejected.

> [!NOTE]
> **Idempotency**: The `Fireproof` message is **not idempotent**. If an Actor is already in Fireproof status, a
> subsequent `Fireproof` message **MUST** be rejected. This prevents redundant Merkle tree entries and ensures clear
> state transitions. Implementations **MUST** track whether an Actor is currently in Fireproof status and reject
> duplicate `Fireproof` messages accordingly.

#### Fireproof Attributes

* `action` -- **string (Action Type)** (required): Must be set to `Fireproof`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user. Encrypted.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
  * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.

#### Fireproof Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `Fireproof` message are as follows:

1. Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an
   error status.
2. Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals `message.actor`
   from the Protocol Message. If they are not identical, return an error status.
3. If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
4. If the `key-id` is provided, select this public key for the given Actor and proceed to step 6. If there is no public
   key for this Actor with a matching `key-id`, return an error status.
5. If a `key-id` was not provided, perform step 6 for each valid and trusted public key for this Actor until one
   succeeds. If none of them do, return an error status.
6. Validate the message signature for the given public key.
7. If the signature is valid in step 6, process the message.

### UndoFireproof

This reverts the Fireproof status for a given Actor, re-enabling account recovery by instance administrators.

`UndoFireproof` is intended to allow ActivityPub users a way to opt back into account recovery. By issuing one to the
Public Key Directory server, a user accepts the risk of a malicious instance administrator issuing a `BurnDown` on their
behalf.

If the user is not in `Fireproof` status, this message is rejected.

#### UndoFireproof Attributes

* `action` -- **string (Action Type)** (required): Must be set to `UndoFireproof`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user. Encrypted.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
  * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.

#### UndoFireproof Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `UndoFireproof` message are as follows:

1. Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an
   error status.
2. If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
3. Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals `message.actor`
   from the Protocol Message. If they are not identical, return an error status.
4. If the `key-id` is provided, select this public key for the given Actor and proceed to step 6. If there is no public
   key for this Actor with a matching `key-id`, return an error status.
5. If a `key-id` was not provided, perform step 6 for each valid and trusted public key for this Actor until one
   succeeds. If none of them do, return an error status.
6. Validate the message signature for the given public key.
7. If the signature is valid in step 6, process the message.

### AddAuxData

See [Auxiliary Data](#auxiliary-data) above for an explanation.

These messages will append some Auxiliary Data to an Actor, provided that the Public Key Directory server supports the
relevant extension, and the data provided conforms to whatever validation criteria the extension defines.

#### AddAuxData Attributes

* `action` -- **string (Action Type)** (required): Must be set to `AddAuxData`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user. Encrypted.
  * `aux-type` -- **string (Auxiliary Data Type)** (required): The identifier used by the Auxiliary Data extension.
  * `aux-data` -- **string** (required): The auxiliary data. Encrypted.
  * `aux-id` -- **string** (optional): See [Auxiliary Data Identifiers](#auxiliary-data-identifiers). If provided,
    the server will validate that the aux-id is valid for the given type and data. 
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the Aux Data.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
    * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.
    * `aux-data` -- **string (Cryptography key)** (required): The key used to encrypt `message.aux-data`.

#### AddAuxData Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `AddAuxData` message are as follows:

1. Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an 
   error status.
2. Using `symmetric-keys.aux-data`, decrypt `message.aux-data`. If the decryption fails, return an error status.
3. If `message.aux-type` does not match any of the identifiers for supported Auxiliary Data extensions for this Public 
   Key Directory, abort.
4. Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals `message.actor`
   from the Protocol Message. If they are not identical, return an error status.
5. If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
6. If the `key-id` is provided, select this public key for the given Actor and proceed to step 8. If there is no public
   key for this Actor with a matching `key-id`, return an error status.
7. If a `key-id` was not provided, perform step 8 for each valid and trusted public key for this Actor until one
   succeeds. If none of them do, return an error status.
8. Validate the message signature for the given public key.
9. If the signature is valid in step 8, validate the contents of `message.aux-data` in accordance to the rules defined
   in the extension for the given `message.aux-type`. Otherwise, return an error status.

### RevokeAuxData

This revokes one [Auxiliary Data](#auxiliary-data) record for a given Actor.

#### RevokeAuxData Attributes

* `action` -- **string (Action Type)** (required): Must be set to `RevokeAuxData`.
* `message` -- **map**
  * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user.
    This may be encrypted (if `symmetric-keys.actor` is set at the time of creation).
  * `aux-type` -- **string (Auxiliary Data Type)** (required): The identifier used by the Auxiliary Data extension.
  * `aux-data` -- **string** (optional): The auxiliary data. Encrypted.
  * `aux-id` -- **string** (optional): See [Auxiliary Data Identifiers](#auxiliary-data-identifiers). If provided, 
    the server will validate that the aux-id is valid for the given type and data.
  * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
    * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.
    * `aux-data` -- **string (Cryptography key)** (optional): The key used to encrypt `message.aux-data`.

Note that either `message.aux-data` **OR** `message.aux-id` is required in order for revocation to succeed.

#### RevokeAuxData Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server, the specific rules for
validating an `RevokeAuxData` message are as follows:

1.  Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails,
    return an error status.
2.  If `symmetric-keys.aux-data` is provided, decrypt `message.aux-data`. If the decryption fails, return an error
    status. If a plaintext `message.aux-data` is provided without a symmetric key, abort.
3.  Verify the `actor` field from [the ActivityPub message](#wire-format-for-protocol-messages) equals `message.actor`
    from the Protocol Message. If they are not identical, return an error status.
4.  If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
5.  If `message.aux-id` is provided, proceed to step 7.
6.  Otherwise, if `message.aux-data` is provided, recalculate the expected `aux-id`, then proceed to step 7.
7.  If there is no existing Auxiliary Data with a matching `aux-id` (whether provided or calculated), abort.
8.  If the `key-id` is provided, select this public key for the given Actor and proceed to step 10. If there is no public
    key for this Actor with a matching `key-id`, return an error status.
9.  If a `key-id` was not provided, perform step 10 for each valid and trusted public key for this Actor until one
    succeeds. If none of them do, return an error status.
10. Validate the message signature for the given public key.
11. If the signature is valid in step 10, proceed with the revocation of the Auxiliary Data for this Actor.

## Special Protocol Messages

The three special case Protocol Message types are:

* [BurnDown](#burndown) - Allows instance moderators to reset an Actor's keys and auxiliary data
  (unless they are Fireproof)
* [Checkpoint](#checkpoint) - Performs no real operation, only serves to cross-commit the latest Merkle Root from one
  Public Key Directory to another.
* [RevokeKeyThirdParty](#revokekeythirdparty) - These immediately revoke the public key. Useful for security researchers
  that identify leaked secret keys. Submission does not require the cooperation of the client or instance. To that end,
  you can submit them directly via HTTP to the Public Key Directory.

### BurnDown

> [!NOTE]
> BurnDown will not be sent through the usual ActivityPub flow.

A `BurnDown` message acts as a soft delete for all public keys and auxiliary data for a given Actor, unless they are
under the effect of [Fireproof](#fireproof).

BurnDown support is optional. Public Key Directory servers will announce its support via [the /api/info](#get-apiinfo)
endpoint.

Unlike most Fediverse messages, a `BurnDown` is issued by an operator account on the Fediverse instance that hosts the
Actor in question. Servers are responsible for ensuring only trusted administrators are permitted to issue `BurnDown`
messages for other users.

This allows a user to issue a self-signed `AddKey` and start over.

#### BurnDown Attributes

* `action` -- **string (Action Type)** (required): Must be set to `BurnDown`.
* `message` -- **map**
    * `actor` -- **string (Actor ID)** (required): The canonical Actor ID for a given ActivityPub user that is being
      burned down. Encrypted.
    * `operator` -- **string (Actor ID)** (required): The instance operator that is issuing the `BurnDown` on behalf
      of the user. Encrypted.
    * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
* `key-id` -- **string (Key Identifier)** (optional): The key that is signing the revocation.
* `otp` -- **string (One-Time Password)** (optional, but required if enabled): A one-time password (see [TOTP](#totp)).
* `recent-merkle-root` -- **string (Merkle Root)** (required): [Used for plaintext commitment](#recent-merkle-root-included-in-plaintext-commitments)
* `symmetric-keys` -- **map**
    * `actor` -- **string (Cryptography key)** (required): The key used to encrypt `message.actor`.
    * `operator` -- **string (Cryptography key)** (required): The key used to encrypt `message.operator`.

#### BurnDown Validation Steps

After validating that the Protocol Message originated from the expected Fediverse Server (via a valid HTTP Message
Signature from the [request to the appropriate HTTP endpoint](#post-apiburndown)), the specific rules for validating a
`BurnDown` message are as follows:

1.  Using `symmetric-keys.actor`, decrypt `message.actor` to obtain the Actor ID. If the decryption fails, return an
    error status.
2.  If there is no prior Protocol Message with a plaintext Actor ID that matches the decrypted `message.actor`, abort.
3.  Using `symmetric-keys.operator`, decrypt `message.operator` to obtain the Actor ID for the Operator. If the
    decryption fails, return an error status.
4.  Verify that the outer plaintext wrapper's `actor` equals the decrypted operator Actor ID and that the HTTP
    Message Signature authenticates that operator. This endpoint does not use an ActivityPub envelope.
5.  Check that the HTTPS origins (scheme, hostname, and effective port) of the operator and target Actor IDs match.
    If they do not, reject.
6.  If the target Actor is [fireproof](#fireproof), reject.
7.  If `key-id` is provided, select the matching active public key belonging to the operator and verify the Protocol
    Message signature with it. If no such key exists or the signature is invalid, reject.
8.  Otherwise, try the operator's active public keys until a Protocol Message signature verifies. If none does, reject.
9.  If the instance has enrolled a TOTP secret with this PKD, require and verify `otp`. Reject an invalid or reused
    code. Consume a valid code atomically with acceptance of the message.
10. Accept the message and perform the reset atomically. No key-selection branch may skip steps 4 through 6.

> [!IMPORTANT]
> **Atomicity Requirement**: When a `BurnDown` Protocol Message is accepted (i.e., the actor **MUST NOT** be Fireproof),
> implementations **MUST** atomically perform the following operations within one transaction:
> 
> 1. Mark all public keys for the specified Actor as revoked
> 2. Mark all Auxiliary Data associated with the Actor as revoked
>
> These operations **MUST** be performed as a single atomic transaction. Partial state (e.g., keys deleted but auxiliary
> data remaining) creates security vulnerabilities and violates the protocol invariant that BurnDown completely resets 
> Actor state.

Note: Processing the message **SHOULD** also require a valid one-time password (OTP). See more [below](#totp).

### Checkpoint

Unlike other Protocol Message types, this one will strictly be performed from one Public Key Directory to another. See
[the Witness co-signing section](#witness-co-signing) for context.

`Checkpoint` messages contain three critical pieces of context, to be committed into the recipient's Transparency Log
ledger:

1. The current Merkle root of the sender (`from-root`).
2. The most recent *validated* Merkle root of the recipient (`to-validated-root`).
3. The current public key of the sender (`from-public-key`).

By "validated", we mean that the sender has reconstructed the current state of mappings between Actors and public keys,
as well as Actors to auxiliary data, of the recipient's history.

The third item (`from-public-key`) also provides a mechanism for Public Key Directory instances to announce new public
keys to their peers, in the event that a rotation is necessary.

Checkpoint messages are purely informational, and only serve to cross-commit Merkle roots onto each other's histories,
so that a specific Merkle root can be verified to exist within a point in time with respect to other ledgers' Merkle
roots.

#### Checkpoint Attributes

* `action` -- **string (Action Type)** (required): Must be set to `Checkpoint`.
* `message` -- **map**
   * `time` -- **string (Timestamp)** (required): The current [timestamp](#timestamps).
   * `from-directory` -- **string (URL)** (required): Must be set to the public URL of the PKD sending this Message.
   * `from-root` -- **string (Merkle Root)** (required): The Merkle root of the PKD that is signing this request.
   * `from-public-key` -- **string (Public Key)** (required): The current public key for the PKD sending the request.
   * `to-directory` -- **string (URL)** (required): Must be set to the public URL of the recipient PKD for this Message.
   * `to-validated-root` -- **string (Merkle Root)** (required): The latest validated Merkle root of the recipient server.

#### Checkpoint Validation Steps

1. Verify that `action` is set to `Checkpoint`.
2. Verify that `message.from-directory` exists strictly within an allow-list of accepted directories. If not, reject.
3. Verify that `message.to-directory` matches the current Public Key Directory's canonical URL. If not, reject.
4. Verify that `message.time` is within a reasonably recent time window (e.g. `86400` seconds, or 24 hours). If not,
   reject.
5. Verify that `message.to-validated-root` is [recent](#recent-merkle-root-included-in-plaintext-commitments). If not,
   reject.
6. Asynchronously fetch the current public key from the sender's PKD, compare with `message.from-public-key`. If they
   are not identical at the time of insertion, abort.
7. Validate the message signature for the given public key in `from-public-key`.
8. Store the Checkpoint message in the underlying ledger.

### RevokeKeyThirdParty

This is a special message type in two ways:

1. It can bypass the Fediverse server entirely, and be submitted directly to the Public Key Directory.
2. It can be issued by an unrelated third party.

If an Actor loses their last active key, they may enroll a fresh key under the self-signed `AddKey` rules.

Since you need the secret key to generate the revocation token for a given public key, `Fireproof` does not prevent
third parties from revoking public keys.

This does not cancel out a previous `Fireproof` status. Future `BurnDown` messages are rejected while the Actor is 
Fireproof.

Because the contents of this revocation token are signed, no `signature` is needed outside the revocation token. Nor is 
any `key-id`.

#### RevokeKeyThirdParty Attributes

* `action` -- **string (Action Type)** (required): Must be set to `RevokeKeyThirdParty`.
* `revocation-token` --**string** (required): See [Revocation Tokens](#revocation-tokens).

#### RevokeKeyThirdParty Validation Steps

These tokens can be submitted directly to the Public Key Directory server at any time, with or without the involvement
of any Fediverse instances.

1. Decode the revocation token from base64url.
2. Split the revocation token into `version`, `REVOCATION_CONSTANT`, `public_key`, and `signature`
   using the exact lengths for that version. Reject malformed encodings, unsupported versions, an incorrect
   `REVOCATION_CONSTANT`, invalid public keys, or trailing bytes before attempting any state change.
3. Validate signature for  `version || REVOCATION_CONSTANT || public_key`, using `public_key`.
4. Reject an invalid signature. For a valid token, atomically record a permanent revocation marker keyed by
   (token version, raw public key) and revoke every active mapping for that key across this directory.
   Record the marker even if the key has never been enrolled. A duplicate performs no transition and adds no entry.
5. For each Actor who lost their last active key in this transition, revoke all their active auxiliary data.
   Actors retaining an active key keep their auxiliary data. Preserve Fireproof status.
   Perform these updates in the same transaction as the marker and log entry.

## The Federated Public Key Directory

### Encryption of Protocol Messages

Protocol Messages **MAY** originate from an end user (via client-side software) or a Fediverse instance.

Protocol messages that originate client-side **MUST** be encrypted using [HPKE (RFC 9180)](https://datatracker.ietf.org/doc/rfc9180/),
with the [HPKE ciphersuite](#hpke-cipher-suites) chosen by the server.

When encryption is chosen, the client software **MUST** use a specific public key provided by the Public Key Directory
server for this purpose. 

The Public Key Directory's public key **MAY** rotate frequently, and **SHOULD** be fetched from the server and cached 
client-side for no more than 24 hours. Public Key Directories are not required to rotate this public key.

#### Protocol Message Encryption

`BurnDown` messages **MUST NOT** be encrypted.

`BurnDown` messages also **MUST NOT** be sent via ActivityPub, and therefore are not generated client-side.

When encryption is used, the Protocol Message **MUST** be serialized as a JSON string and then encrypted according to
the specific HPKE cipher suite advertised by the Public Key Directory, using the given public key.

##### Plaintext Padding for Length Hiding

Before HPKE encryption, implementations **MAY** add an optional `padding` field to the signed message JSON. This field:

1. **MUST** contain random bytes encoded as unpadded base64url
2. **MUST NOT** be covered by the Protocol Message signature (it is added after signing)
3. **SHOULD** be used to pad the total plaintext length to a multiple of 1024 bytes (1 KiB)
4. **MUST NOT** cause the total plaintext to exceed 16 MiB (16,777,216 bytes)

The purpose of this padding is to hide the true length of Protocol Messages from network observers, preventing traffic
analysis attacks that could reveal information about message types or content lengths.

Example padded message structure before HPKE encryption:

```json5
{
  "!pkd-context": "https://github.com/fedi-e2ee/public-key-directory/v1",
  "action": "AddKey",
  "message": { /* ... */ },
  "recent-merkle-root": "pkd-mr-v1:...",
  "signature": "base64url-signature",
  // Padding added AFTER signature, not covered by signature:
  "padding": "AAAAAAAAAAAAAAAAAAAAAAAAAAAA..."  // Random bytes, base64url-encoded
}
```

Public Key Directories **MUST** ignore the `padding` field when validating signatures and processing messages.

When encrypting, the AAD parameter of the HPKE encryption **MUST** be set to the Server Encapsulation Key Identifier.
See [HPKE Rules for Encrypted Protocol Messages](#hpke-rules-for-encrypted-protocol-messages) for details.

The result of the ciphertext will be encoded with unpadded [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5).

See [Wire Format for Protocol Messages](#wire-format-for-protocol-messages) for details.

#### Protocol Message Decryption

If the request includes `encrypted-message`, verify the HTTP Message Signature and then decode the
[HPKE wire value](#ciphertext-encoding). Decrypt using the Server Encapsulation Key Identifier as AAD.

Decryption failures count as rejections and incur a [rate-limiting penalty](#rate-limiting-bad-requests).

The result of a successful decryption **MUST** be a string that corresponds to a JSON-encoded Protocol Message.

If the decrypted JSON contains a `padding` field, it **MUST** be ignored. The `padding` field is not covered by the
Protocol Message signature and exists solely for length hiding.

### HPKE Rules for Encrypted Protocol Messages

#### HPKE Configuration

Protocol Message encryption **MUST** use HPKE Base mode (`mode_base`, `0x00`) with a fresh encapsulation and a new
sender context for each message. Exactly one `Seal` operation is performed per context, at sequence number zero.
PSK and authenticated HPKE modes are not used; Protocol Message signatures supply sender authentication.

The `info` parameter **MUST** always be set to the UTF-8 string, `fedi-e2ee/public-key-directory:v1:protocol-message`.

The `aad` parameter will be set to the Server Encapsulation Key Identifier. This is calculated using HMAC, with the
ciphersuite's configured hash function, of the UTF-8 string message, `fedi-e2ee/public-key-directory:v1:key-id`, with
the Encapsulation Key as the HMAC key.

The purpose of these configurations is domain separation.

#### Ciphertext Encoding

Let `enc` be the encapsulated key returned by `SetupBaseS` and `ct` the output of its single `Seal(aad, plaintext)`
operation, including the AEAD tag. The wire string **MUST** be `hpke:` followed by unpadded base64url of `enc || ct`.
The receiver splits off exactly `Nenc` bytes for `enc`, where `Nenc` is defined by the selected KEM, and passes the
remainder to `Open` in a fresh `SetupBaseR` context. Inputs shorter than `Nenc` plus the AEAD tag length are rejected.
No library-specific serialization, nonce prefix, or length prefix is added.

The encrypted wrapper **MUST** also carry `hpke-key-id` and `hpke-ciphersuite`, copied from the server key response.
`hpke-key-id` is unpadded base64url of the raw Server Encapsulation Key Identifier defined above. The PKD **MUST**
select the matching retained key and suite, recompute the identifier, and use the raw identifier as AAD. Unknown key
identifiers or mismatched suites are rejected. Servers **SHOULD** retain superseded decapsulation keys for at least
24 hours after last advertising them, matching the permitted public-key cache lifetime. If a key must be retired
immediately, queued messages encrypted to it will fail decryption.

### Protocol Message Processing

Most [Protocol Messages](#protocol-messages) will be received through ActivityPub.

* [`BurnDown`](#burndown) will be sent to a dedicated HTTP endpoint. While these messages **MAY** be generated 
  client-side by the moderator, the PKD server **MUST NOT** accept a BurnDown request through its ActivityPub inbox.
* [`RevokeKeyThirdParty`](#revokekeythirdparty) can be sent via HTTP request to the JSON REST API.

Each type of Protocol Message has its own specific validation steps. This section defines the workflow for handling all
ProtocolMessages.

#### Rate-Limiting Bad Requests

The first step should be checking the source of the request against a rate-limiting protocol with exponential back-off.

Rejected or invalid Protocol Messages will increase the counter for that client or Fediverse server and for the IP 
address that sent the request. Each value of the counter doubles the amount of time that must pass between subsequent
requests, beginning with a configurable parameter (default = 100 milliseconds) for the first failure.

Public Key Directories **MAY** specify a maximum time between requests from misbehaving instances. It is not required to
have a maximum penalty time.

If the request has an entry in the Bad Request table based on server identity or IP address, the timestamp of the last
request + the current penalty is compared to the current time. If insufficient time has elapsed, the request is dropped,
and the server responds with an HTTP 429 error.

After a period of time equal to twice the penalty has passed, the counter will be decremented by 1, until it reaches 0.
At this point, the item is removed from the Bad Request table.

Attempting to send requests that trigger rate limit rejection **MAY** incur additional penalties, depending on server
configuration, but it isn't required. Public Key Directories **MAY** also permanently block Fediverse Servers that 
routinely misbehave at their operator's discretion. 

[TOTP Messages](#totp) **MUST** employ aggressive rate-limiting for incorrect guesses, but for which the HTTP Signature
was valid (i.e., the request originated from the instance).

#### Protocol Message Parsing

Dispatch a direct `POST /api/revoke` using [its endpoint rules](#post-apirevoke) before outer-actor authentication.
For ActivityPub delivery, extract the JSON string in the Note's `content` field; for dedicated HTTP APIs, parse the
request body using that endpoint's wrapper format. Authenticate the HTTP request and bind its signing identity to
the outer actor before dispatching the extracted [Protocol Message](#protocol-messages).

The blob **MAY** be encrypted from the client software. See [Protocol Message Encryption](#protocol-message-encryption).
If so, the outer JSON object uses the [HPKE-encrypted wrapper](#hpke-encrypted-protocol-message-format), including
its actor, key identifier, and cipher suite.

Protocol Messages encrypted with HPKE in this way **MUST** always include an HTTP Signature header, and it **MUST** be 
valid.

Plaintext HTTP requests carrying `RevokeKeyThirdParty` **MAY** be signed with an HTTP Signature; all other actions
require one. When present, first
[verify the HTTP Signature](https://swicg.github.io/activitypub-http-signature/#how-to-verify-a-signature) on the
message, according to the ActivityPub specification.

Any invalid HTTP Signatures count as a rejection and incur a rate-limiting penalty, even if the Protocol Message type
does not require signatures.

Encrypted Protocol messages **MUST** be decrypted after the signature verification is complete. Decryption of Protocol
Messages is described [in a previous section](#protocol-message-decryption). Encryption is performed client-side by the
user.

If the decrypted Protocol Message is a `BurnDown`, the Public Key Directory **MUST** discard it. BurnDown messages 
**MUST** be sent by the instance server through a separate HTTP API, with a valid HTTP Message Signature for the
operator issuing the BurnDown.

The instance is responsible for ensuring that only administrators **MAY** send a `BurnDown` to a Public Key Directory.

With the sole exception of `RevokeKeyThirdParty`, all Protocol Messages require an HTTP Signature. A missing signature 
in these instances is treated as invalid, and incurs a rate-limiting penalty.

The JSON blob should then be deserialized into an Object and handled appropriately (see next subsection).

#### Handling Protocol Messages

Every Protocol Message received by a Public Key Directory **MUST** be unique. Additionally, the timestamp for most
message types (except `RevokeKeyThirdParty`) **MUST** be present and within a reasonable window. Public Key Directories
**MAY** configure a preferred time window for timestamps, but it **MUST** be no greater than 30 days (2592000 seconds).

For `RevokeKeyThirdParty`, dispatch the minimal record directly to [token validation](#revokekeythirdparty-validation-steps).
For all other actions, verify that `!pkd-context` matches the expected value for a Public Key Directory Protocol 
Message. If it is absent or mismatched, discard the message. Servers **MAY** count this as an invalid message that 
incurs a rate limit penalty, but it is not required.

Once we have established the `!pkd-context` matches, the `action` should be examined. If the action is one of the 
following, a valid HTTP Signature **MUST** have been sent with the message: `AddKey`, `MoveIdentity`.

If the `action` is not one of the expected values (see [Protocol Messages](#protocol-messages)), discard the message.
This may indicate a newer specification.

Next, pass the deserialized JSON to a handler (function, class, etc.) for that specific action type. This behavior
**MUST** implement the validation steps relevant to the appropriate Protocol Message.

Whenever a handler selects a signing key by `key-id`, it **MUST** verify that the key is active and belongs to the Actor
whose signature is required (`old-actor` for migration and `operator` for BurnDown). An unsigned key hint **MUST NOT**
permit the use of a revoked key or a key belonging to another Actor.

Validation, replay detection, log ordering, and the corresponding state transition **MUST** be serialized so each
accepted message is validated against the state immediately preceding its log entry. For `MoveIdentity`, validate both
Actor IDs in that transaction.

After validation, durably record the accepted Protocol Message and its state transition before acknowledging success.
The log and database **MUST** recover to the same accepted prefix after a crash. Implementations **MAY** use a 
transactional journal followed by recoverable log publication; no root may be served as current until its state is
available. If insertion fails, return an HTTP 500 response and do not expose a partially applied transition.

### TOTP

Every Fediverse instance may enroll a secret key for use with [TOTP (RFC 6238)](https://www.rfc-editor.org/rfc/rfc6238.html).
If one is enrolled for a given instance, an TOTP challenge will be required in order to successfully issue a 
[BurnDown](#burndown) protocol message, or to rotate or disenroll the TOTP secret.

Every enrolled Fediverse instance will have one TOTP secret that may be shared across administrators, for the following
reasons:

1. The Public Key Directory doesn't know which Actor on a given instance is an administrator, and which isn't.
2. If an attacker gets root access to your instance, if TOTPs were per-Actor, they could just issue protocol messages
   from an Actor that has not enrolled a TOTP secret before. (Or enroll a fresh TOTP secret for a desired Actor.)

Instead of per-Actor, we constrain the TOTP secret to affect the entire instance (should anyone choose to issue a
BurnDown on behalf of other users).

There are four TOTP operations, but none of them will result in a Protocol Message or change to the underlying Merkle
Tree state.

#### TOTP Configuration

* Time window size: **`30` seconds**
* Hash function: **`SHA-512`**
* OTP length: **`8` digits**

Some authenticator apps do not support these parameters.

#### TOTP Enrollment

TOTP secret keys must be 256 bits of randomness. This secret value will be encoded with base32
([RFC 4648, section 6](https://www.rfc-editor.org/rfc/rfc4648.html#section-6)) when served to the end users (e.g.,
via a QR code).

This secret must be shared with the Public Key Directory instance, [encrypted with HPKE like Protocol Messages](#encryption-of-protocol-messages).

In addition, the one-time passwords for two successive time windows must be included. Both of these one-time passwords
**MUST** be valid for the decrypted secret key before it is accepted by the Public Key Directory.

This operation **MUST** fail if there is already a TOTP secret enrolled for an instance.

See the [corresponding JSON REST API endpoint](#post-apitotpenroll) for details.

#### TOTP Disenrollment

This removes the TOTP shared secret for this instance stored in the Public Key Directory.

This disables TOTP verification for BurnDown messages issued by the entire instance.

This operation **MUST** fail if there is no TOTP secret enrolled for an instance.

See the [corresponding JSON REST API endpoint](#post-apitotpdisenroll) for details.

#### TOTP Rotation

This is congruent to disenrolling the old secret and enrolling a new secret in one step.

See the [corresponding JSON REST API endpoint](#post-apitotprotate) for details.

#### TOTP Signatures

HTTP requests to enroll, disenroll, or rotate the TOTP secret will include a [construction congruent to protocol signatures](#protocol-signatures),
with the following tweaks:

* The signed `action` is the literal, case-sensitive value on the wire: `TOTP-Enroll`, `TOTP-Disenroll`, or `TOTP-Rotate`.
* The HTTP body carries its object under `enrollment`, `disenrollment`, or `rotation`, respectively.
  In PAE, that operation-specific field name replaces `message`. Its value piece is `canonical_json` of the
  corresponding object. For example, disenrollment uses the six pieces `!pkd-context`, its value, `action`,
  `TOTP-Disenroll`, `disenrollment`, and the canonical object bytes.
* The `recent-merkle-root` will be omitted.

Each message-equivalent object **MUST** have an `actor-id` field, which identifies the Actor whose
key is used when verifying the message.

The Public Key Directory software **MUST** verify that the Actor ID belongs to the instance in scope for the TOTP.
Additionally, the HTTP Signature on the HTTP request body **MUST** also verify with a public key for the same Actor.

#### TOTP Verification

Per [RFC 6238, Section 5.2](https://datatracker.ietf.org/doc/html/rfc6238#section-5.2), each one-time password will have
a time-window size of 30 seconds, and a maximum of 2 previous windows will be accepted.

When enrolling, two successive one-time passwords are necessary (both (t) and (t-1) for any given time window, t).

> [!IMPORTANT]
> **One-Time Use Requirement**: Each TOTP code **MUST** be accepted for verification only once. Implementations
> **MUST** track which TOTP codes have been successfully used within the valid time window (current, t-1, and t-2)
> and reject any attempt to reuse the same code, even if it remains within the 90-second validity window (3 × 30
> seconds). This prevents replay attacks where an attacker captures a valid TOTP code and reuses it before expiration.
> The tracking state for used codes **MAY** be cleared after the code's time window has fully expired (i.e., after
> 90 seconds from first use).
>
> One way to accomplish this is to cache the timestamp window with a cache TTL for t+2 windows.

During validation, only one valid window is accepted.

### JSON REST API

This section documents the JSON REST API available over HTTPS. Response bodies will be JSON (if the status code is 200).
If applicable, HTTP request bodies are also expected to be JSON.

All responses containing inclusion proofs additionally require the common proof metadata defined in
[Tlog Integration](#tlog-integration). That requirement applies to each proof-bearing object in list responses.

Every HTTP response will include a signature over the HTTP response body, which will be sent as an additional HTTP
header, adhering to [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html).
Public Key Directory software **MUST NOT** support the HMAC, RSA, ECDSA, or JWS signature algorithms from RFC 9421.
Only [EdDSA over edwards25519](https://www.rfc-editor.org/rfc/rfc9421.html#name-eddsa-using-curve-edwards25) and
ML-DSA-44 using the [C2SP post-quantum HTTP Message Signatures profile](https://c2sp.org/httpsig-pq) with 
`alg="ml-dsa-44"` may be used for HTTP Message Signatures.

A single HTTP message **MAY** carry both an Ed25519 signature and an ML-DSA-44 signature. Each signature **MUST** be
verified independently against its own RFC 9421 signature base. If both signatures are required by local policy, the
message **MUST NOT** be accepted unless both signatures are valid.

#### Error Responses

When an API request fails, the server **MUST** return an appropriate HTTP status code and a JSON response body with the
following structure:

| Response Field | Type   | Remarks                                         |
|----------------|--------|-------------------------------------------------|
| `!pkd-context` | string | Domain separation: `fedi-e2ee:v1/api/error`     |
| `error`        | string | A machine-readable error code (see table below) |
| `message`      | string | A human-readable error description              |

Common error codes:

| Error Code             | HTTP Status | Description                                               |
|------------------------|-------------|-----------------------------------------------------------|
| `not_found`            | 404         | The requested resource does not exist                     |
| `invalid_request`      | 400         | The request was malformed or missing required parameters  |
| `invalid_signature`    | 400         | The Protocol Message signature verification failed        |
| `rate_limited`         | 429         | Too many requests; retry after the specified time         |
| `merkle_root_stale`    | 400         | The `recent-merkle-root` is too old                       |
| `duplicate_message`    | 409         | This exact Protocol Message was already processed         |
| `unauthorized`         | 401         | HTTP Message Signature verification failed                |
| `fireproof`            | 403         | Operation blocked because the Actor is Fireproof          |
| `internal_error`       | 500         | An unexpected server error occurred                       |

**Example Error Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/error",
  "error": "not_found",
  "message": "No actor found with the specified ID"
}
```

#### Rate Limiting Headers

When rate limiting is in effect (see [Rate-Limiting Bad Requests](#rate-limiting-bad-requests)), responses **SHOULD**
include the following HTTP headers:

| Header              | Description                                                                                                             |
|---------------------|-------------------------------------------------------------------------------------------------------------------------|
| `Retry-After`       | Seconds until the client may retry (per [RFC 7231 §7.1.3](https://datatracker.ietf.org/doc/html/rfc7231#section-7.1.3)) |
| `X-RateLimit-Limit` | Maximum requests allowed in the current window                                                                          |
| `X-RateLimit-Reset` | Unix timestamp when the rate limit window resets                                                                        |

When a request is rejected due to rate limiting, the server **MUST** return HTTP status 429 with the `Retry-After`
header indicating when the client may retry.

#### GET api/actor/:actor_id

Purpose: List aggregate data about a given actor.

If there is no data for a given `:actor_id`, this will return an HTTP 404 error. This can happen if an Actor ID is not
known to this Public Key Directory or if a _Right To Be Forgotten_ takedown occurred.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type   | Remarks                                             |
|----------------|--------|-----------------------------------------------------|
| `!pkd-context` | string | Domain separation                                   |
| `actor-id`     | string | Matches the request parameter, sanitized            |
| `count-aux`    | number | The number of auxiliary data records for this Actor |
| `count-keys`   | number | The number of active public keys for this Actor     |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/actor/info`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/actor/info",
  "actor-id": "https://example.com/alice",
  "count-aux": 5,
  "count-keys": 3
}
```

#### GET api/actor/:actor_id/keys

Purpose: List all currently-trusted public keys for a given actor.

If there is no data for a given `:actor_id`, this will return an HTTP 404 error. This can happen if an Actor ID is not
known to this Public Key Directory or if a _Right To Be Forgotten_ takedown occurred.

An HTTP 200 OK response will contain the following response fields:

| Response Field  | Type     | Remarks                                  |
|-----------------|----------|------------------------------------------|
| `!pkd-context`  | string   | Domain separation                        |
| `actor-id`      | string   | Matches the request parameter, sanitized |
| `public-keys`   | object[] | Array of objects (see next table)        |
| `merkle-root`   | string   | Root of the snapshot used for this list  |
| `tree-size`     | string   | Number of entries in that snapshot       |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/actor/get-keys`.

Each entry in the `public-keys` array will contain the following fields:

| Response Field    | Type     | Remarks                                                                                    |
|-------------------|----------|--------------------------------------------------------------------------------------------|
| `created`         | string   | [Timestamp](#timestamps)                                                                   |
| `key-id`          | string   | See [Key IDs](#key-identifiers)                                                            |
| `inclusion-proof` | string[] | The intermediate nodes on the path needed to validate this Protocol Message's Merkle root. |
| `merkle-root`     | string   | Tree root against which this inclusion proof is generated                                                           |
| `public-key`      | string   | Public key                                                                                 |

Only non-revoked public keys will be included in this list.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/actor/get-keys",
  "actor-id": "https://example.com/alice",
  "merkle-root": "pkd-mr-v1:<snapshot-root>",
  "tree-size": "9",
  "public-keys": [{
    "created": "1722176511",
    "key-id": "<base64url-key-id>",
    "public-key": "mldsa44:<encoded-key>",
    "leaf-index": "0",
    "tree-size": "9",
    "merkle-root": "pkd-mr-v1:<snapshot-root>",
    "record-root": "pkd-mr-v1:<root-after-first-entry>",
    "entry": "<base64url-entry>",
    "inclusion-proof": ["<node-1>", "<node-2>", "<node-3>", "<node-4>"]
  }]
}
```

#### GET api/actor/:actor_id/key/:key_id

Purpose: Retrieve information about a specific public key.

If there is no data for a given `:actor_id`, this will return an HTTP 404 error. This can happen if an Actor ID is not
known to this Public Key Directory or if a _Right To Be Forgotten_ takedown occurred.

An HTTP 200 OK response will contain the following response fields:

| Response Field     | Type           | Remarks                                                                                    |
|--------------------|----------------|--------------------------------------------------------------------------------------------|
| `!pkd-context`     | string         | Domain separation                                                                          |
| `actor-id`         | string         | Matches the request parameter, sanitized                                                   |
| `created`          | string         | [Timestamp](#timestamps)                                                                   |
| `inclusion-proof`  | string[]       | The intermediate nodes on the path needed to validate this Protocol Message's Merkle root. |
| `key-id`           | string         | See [Key IDs](#key-identifiers)                                                            |
| `merkle-root`      | string         | Tree root against which this inclusion proof is generated                                                           |
| `public-key`       | string         | Public key                                                                                 |
| `revoked`          | string \| null | [Timestamp](#timestamps) (or null)                                                         |
| `revoke-root`      | string \| null | Merkle tree root hash for RevokeKey (or null)                                              |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/actor/key-info`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/actor/key-info",
  "actor-id": "https://example.com/alice",
  "created": "1722176511",
  "inclusion-proof": ["yWF2i5NqdyB9s0nEGnNQpoxSOcIwySMCch5xTOJurwE", "b67xzsl8mtyMGphDa-DNJEyrM0lWIgp94W36svRxjW4", "omGuBQqThwTt-hAFM7Pk_4Yx_21YNe8f8zX_Lxo9dpc"],
  "key-id": "foo",
  "merkle-root": "pkd-mr-v1:rZgQvJn16wkOuNq3ejHqC0zDkuQ-3GBpCR0YP6Xy5yQ",
  "public-key": "mldsa44:1_V6YK9uoawioJfLut6lTBwI3YwqhAwlLDzYCJIQ-J1UPtMh_c3TKKsKIyEt_d_gXAVUZSVMDrB9KknunK67OAesgG9NRpzZ3Nr-nvny6CMI4Sn3Jfz3UurDZ1cXbu6mC6b9litnzpikf6sz3QbGA4m-UFQstQ-KBmpaDlnNDfsKlj6bswJLOvVgJU-HVkuIu1eMqPL9sBc7Iq5iVqnLvjiN2aAp4i8wYDkd3o9V88gyPT_wGETrDrPSKdaUWxO_EfsKXenWrzmLpO4uW1iKqPZ3HC8u7ll3ej9qVvOOt9ArDxU0ak5bDHrMbWll0Q4qK63QwJzH6ugEDT1gF_RGaxbzbLlDUrXsmpF5CF_ZC-oDBX-iq3qsNLHg7MA1Woks5Z_P5u1fV8MySwtiUay2vCBa7yGCPjPSJXd_s08TWw7r0PRliD_uYE_yaHuCdSlGWupONEMd7p4We8eTimZZHrUze5fDEVWQ9-HLCAYfrns5ZHQtcY2Edx91tTNzmja6Rj_FxKtHtYCBbgQoQsV3fBq6aehfinhQ0Q8XAScb6j323UWO_wKGhVlx5g7suD1x7SJNsmD5-EfBLvW6vixKVSQQyPMcdxJv5_5r1NmXmapFS-q2xtrqJjgs_SkRQ62Be_FPI27AAu4-LjJVr5VxQiNDTiKfsbNMYTRE8beWZxz_lHohvI1K6Fp06AvQI78MV0-hpksOIjaE_PfsiRlOSw1HFiamWmMZPqbf22gq6kuCFOUAVbQ_PrIXxXftcbPmmGty3EWtuqXMYTzAx1kHuJYZJKCQYL7yATePtIM21Ah36aIpiPDaf9LF3havLAhkSsZOob3psQc39a1KH2RYC0LOTuhW1ViutVNWCxSN5K84SHM4mbqDTfo-ObKdn5-YAnqomJFVlEb5lsctXJXIXWM8fnPJTuAJY0UL63SvxWZV9ETgB48QKowePZGfzKY338bP-sDO_ozmtCkKIlld2h5wsVGJBHupjoUqdMx8ZRTWegEBnCZDwNQesKLpy2wNhLqqdYmmFKVwHPyeFZGOdSoFc6HoSzOgW4Rzc6y4-W0gMXs72LZeagrcZW9zkTN3GQngREfK-cX-Qeqi1QWnzwzYa-T1uSJJawjVpb3wqQM104YmN1YTvICEd7uhmktc4fv0_-EBV3OhXR0F59FsKkKkb3WwmGpQGjUb41DxsS_K8q1C9gApeqYak63EQ-EITE9ts_FJM8y255Ygyye6omO3Sy6QnHxhdbvUJpaQjqM1BpmLJA4tRnUh1nAHWL0ta2K-rHuLjbDNTdRT_a6jsRO1mA7H3k1-K8Qj-DnI7RV90O56O2Fwo7jxqnr0ovmSJ5H4lm3sTMGKR9gXmgL3EtagcHYXG6jzmqpgUGM1pvTe1cA0woriH9B18lhM1mUPW2qCmjJbCdTqTrqPIRuwYxxUQpve5jnhYIVm7hgU8MKPavSlHNHsaSsQOEkhRYTSw5YtMk3UX9PDbuhtN0-SAeLw6_30AaviJTMC57Pwxm0SXtuiTy7R0w4X4KEnHpYkeD0aUuem6cvl9iDCX5prPIldPtpAHfJGEGfXdb1AMzMG-xdR3JZ7KADVN50p5C6I1aGghuaqKjt11OMbJdissxoMZt31lD62VaW2sEws3pbYBIiI-r8_vStIIxzH2ukaMZxph7radY5N9u91iRZmAA9r9UmDuR-SwhaXiE6otlG-HxMoWwqn1guOpMajf0lFL7LZr-UhDILG3_dVr9lkqg",
  "revoked": null,
  "revoke-root": null
}
```

#### GET api/actor/:actor_id/auxiliary

Purpose: List all currently-trusted auxiliary data for a given actor.

If there is no data for a given `:actor_id`, this will return an HTTP 404 error. This can happen if an Actor ID is not
known to this Public Key Directory or if a _Right To Be Forgotten_ takedown occurred.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type     | Remarks                                  |
|----------------|----------|------------------------------------------|
| `!pkd-context` | string   | Domain separation                        |
| `actor-id`     | string   | Matches the request parameter, sanitized |
| `auxiliary`    | object[] | Array of objects (see next table)        |
| `merkle-root`  | string   | Root of the snapshot used for this list  |
| `tree-size`    | string   | Number of entries in that snapshot       |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/actor/aux-info`.

Each entry in the `auxiliary` array includes `inclusion-proof`, `merkle-root` and the common proof metadata
(`tree-size`, `leaf-index`, `entry`, `record-root`), in addition to the following fields:

| Response Field | Type   | Remarks                                          |
|----------------|--------|--------------------------------------------------|
| `aux-id`       | string | [Auxiliary Data ID](#auxiliary-data-identifiers) |
| `aux-type`     | string | [Auxiliary Data Type](#auxiliary-data)           |
| `created`      | string | [Timestamp](#timestamps)                         |

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/actor/aux-info",
  "actor-id": "https://example.com/alice",
  "merkle-root": "pkd-mr-v1:<snapshot-root>",
  "tree-size": "3",
  "auxiliary": [{
    "aux-id": "<base64url-auxiliary-id>",
    "aux-type": "openssh",
    "created": "1730902835",
    "leaf-index": "2",
    "tree-size": "3",
    "merkle-root": "pkd-mr-v1:<snapshot-root>",
    "record-root": "pkd-mr-v1:<snapshot-root>",
    "entry": "<base64url-entry>",
    "inclusion-proof": ["<root-of-first-two-entries>"]
  }]
}
```

#### GET api/actor/:actor_id/auxiliary/:aux_data_id

Purpose: Retrieve information about a specific auxiliary data.

If there is no data for a given `:actor_id`, this will return an HTTP 404 error. This can happen if an Actor ID is not
known to this Public Key Directory or if a _Right To Be Forgotten_ takedown occurred.

An HTTP 200 OK response will contain the following response fields:

| Response Field    | Type           | Remarks                                                                                    |
|-------------------|----------------|--------------------------------------------------------------------------------------------|
| `!pkd-context`    | string         | Domain separation                                                                          |
| `actor-id`        | string         | Matches the request parameter, sanitized                                                   |
| `aux-data`        | string         | Auxiliary Data Contents                                                                    |
| `aux-id`          | string         | [Auxiliary Data ID](#auxiliary-data-identifiers)                                           |
| `aux-type`        | string         | [Auxiliary Data Type](#auxiliary-data)                                                     |
| `created`         | string         | [Timestamp](#timestamps)                                                                   |
| `inclusion-proof` | string[]       | The intermediate nodes on the path needed to validate this Protocol Message's Merkle root. |
| `merkle-root`     | string         | Tree root against which the inclusion proof was generated                                                       |
| `revoked`         | string \| null | [Timestamp](#timestamps) (or null)                                                         |
| `revoke-root`     | string \| null | Merkle tree root hash for RevokeAuxData (or null)                                          |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/actor/get-aux`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/actor/get-aux",
  "actor-id": "https://example.com/alice",
  "aux-data": "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
  "aux-id": "XUUDSZSwIWsanCX9Dr4WH5g9p1_pTaK6hZymeISJI0A",
  "aux-type": "age-v1",
  "created": "1730902834",
  "inclusion-proof": ["O4BrUUtPYC3PWIr6uo0o8-zMrH4hT43WLmNrpUJTpKk", "s-91v_WIcTNuyI-EbVTJs71Vq0iNbwj3dWN7akDj5jw", "omGuBQqThwTt-hAFM7Pk_4Yx_21YNe8f8zX_Lxo9dpc"],
  "merkle-root": "pkd-mr-v1:KOspo1eBvXE9ZPyyNmW1sqqFeLqLA5f1LBCYHct1n9c",
  "revoked": null,
  "revoke-root": null
}
```

#### GET api/history

Purpose: View the latest hash stored in the message history.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type   | Remarks                                     |
|----------------|--------|---------------------------------------------|
| `!pkd-context` | string | Domain separation                           |
| `current-time` | string | [Timestamp](#timestamps)                    |
| `created`      | string | [Timestamp](#timestamps)                    |
| `merkle-root`  | string | Merkle tree root hash for the latest record |
| `tree-size`    | string | Number of entries at the advertised root    |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/history`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/history",
  "current-time": "1730905988",
  "created": "1601016659",
  "tree-size": "9",
  "merkle-root": "pkd-mr-v1:XINzPw6Z8ygzDQSZVpGtUmjVIqGVkkzWat_tkuWit3M"
}
```

#### GET api/history/since/:last_hash

Purpose: List up to `PAGINATION_LIMIT` hashes starting after the provided hash, in sequence.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type     | Remarks                           |
|----------------|----------|-----------------------------------|
| `!pkd-context` | string   | Domain separation                 |
| `current-time` | string   | [Timestamp](#timestamps)          |
| `records`      | object[] | Array of objects (see next table) |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/history/since`.

Each entry in the `records` array will contain the following fields:

| Response Field      | Type                        | Remarks                                                                                                                            |
|---------------------|-----------------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `created`           | string                      | [Timestamp](#timestamps)                                                                                                           |
| `encrypted-message` | string                      | Protocol message [with encrypted attributes](#encrypting-message-attributes-to-enable-crypto-shredding) (committed to Merkle tree) |
| `merkle-root`       | string                      | Merkle tree root hash for the latest record                                                                                        |

This API response will only include encrypted messages. To view the plaintext, you will need to call 
`api/history/view/{hash}` for the hash you're interested in.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/history/since",
  "created": "1730905988",
  "encrypted-message": "{\"!pkd-context\":\"https://github.com/fedi-e2ee/public-key-directory/v1\",\"action\":\"AddAuxData\",\"message\":{\"aux-type\":\"ATPXFWGIhyAXzCn7P-Uf2Y5KG28Yk6rg-qjsrhj0dRpTDw5mofhwnWx0ApiYHfwNZ0tDyNrRqBX3lLailS5sdvRpUkwIgwkojB-EzKg3vKzQibxUcBRcZTMoW05DYj9araX3Prs\",\"aux-id\":\"AVVV8gY_bVH7E4BJc4vdWngzSLbOBZCEpq4qQdqozqTfI2mSRHK1bg3NtUQ6oZt34XEdGo8LttPO4hpQeroaotDBzU8PNIjDZercEdjh5Jb5rEBageABiJxlD7zxp31J6nWKnY2_ZEUMWGm5RYjZ9I94UxkrKx2zH1CtYwv2cMw8-7PPst3wIArhUUw\",\"aux-data\":\"ATkdBpiXZa3Va3d4FYrh-q_-NLcTMLPhuIsujD19laqtA9uYvTZtKsPYo88p6GOOodsGe9Vkk3C_-BFIeVIH1bPBU2q3M_ggEjZ-HC1JyWrKFg92fUQDTxcP4Rf8Ow1lsBoyy9YSxwUXisbIjN4qnvkL7KiXXRk\",\"time\":\"1730908981\"},\"recent-merkle-root\":\"ukjCV9E7aCAVKmobj_nvn-1AwTi6Ju21GsVHewiQdBA\",\"signature\":\"PvbedmmfaWZd9PXzjHe0xp9YlxS0U9eN80JFWSbHtINtF33jiWX84OKSkbdOlVHlx-ruVvlNHqz3W5mT_Ji0AurHhybKVuUD5ghH3jGgoiROzQiNhwrt-sMoT_ZL1zHjUQYnrmw1MOyUekt9ZIHrVy8H6ArLBK1hYvrZkHOTMEFeVl2Fbn7nr7SprDvsQb4MPxyy_OA7x8UKe94yd0Z5rvS5Lxn5MfAACt34xsPxAVv3eCVhhedFxaYfJOfs9L9NFh61GDdlkRFK1qvzz3XqWOpMhZeszrzvGwaYnQaFG43qkt9v65hG3jXPgjfq3x6kInOEoPQo4iAGxvMkGGuKNZHwkBCL95hWSWShhv94uJX817Dk9Vldx7aLpl_RGXZV-T-BcMJEhHWFR49qkDXCibRXEgGVfQ1EP1bunD0hVgNnC_pDIOeMRryuMarejwZVkuar5vFgEaVRXveQBZftygNirsdWOc5EfmktBLT5IDklKhZiA71KiHlTTMA0KDnRLKlHFKzOcfMGq20V-mY6YNExH5jN1eVe2xXuU0o5e26koaLf3zsdRmdhLaUZ_NzawsLBUXLL99LkFVKxLWuGuuC9x815k760l4v3JTYx1PgqjCLkI70lyhR9t32cqLYl6BiSD22Fol2WD6pCLKXJLESxYc7O0yTcTfIo4eU2o0sW-1NHNwmCSWU2Lm1-hDIba6pdIPcy0LAc6jO3XncnPIx5uMxcld4wkzao8CaB7PTFlz80KGD_MWMnetcdlrIx3HsUkhq1lOuL6ruso9Jfc3zSGwZcBlAjX795fA0doY2Gb38BDIqu8vK9MKf0FgABntP5SMeMF4pk5lfmoUWv2qq3RL9yQOLB7luCeMceSjudeDvozwQaLGUTuIN_aa5vozaWwlkEJCrDlzzC87gS8pfXjR_xnbihy18OrivoXSgwtDtJJpr09RTwcrvwj0VJyc6r35xn1hlBZua2XYXmYaJml8UjckTejWrAmKUhjOE86ZCzu_1FNd_E-Hc0EA5OFRFDSuU41NRsI8H3usnDmnWE0d237rIr2J0yud8QKOzw_4-OC_xzymhS5uMk9qmlNEMMjwxz3Ru8rtAPqT2pGoU2_dQzV73rlEGUQOLhSvePrwwDKz6s6JqaFLoDdo-duyBTeCp17w6bh_bEWtl1Ytv1wWClgvtDLl5aPY2BQ5Qy3PBARVtTNCjQJ5enyxTEoEYO3l_acFQj3YmLe2yXZYg3oPyxAS74T8hW4d1lba-raXGB5NDXTbNcgFx-9DUBC6MTU6pDLlTchnFYKHcLwJaOLwOfIhshJhkw3BG1VKt-cCtp9Mo36CWEAWFjgbA9sKnVHWOIIP6gUb4XOHbW_mhavzmYHs_SLoN8cycAFi5HJn9vU3I0zHiWQ_2WbobMeB5Xx2615Jf4zucADiIz96oZZXtt_afM8x5ropkNOxEVIYKAAXuzFv41pIaOM0lS2VbDhKCLjtUYgyyDLoxePoEjGc-Ei2My8kLDNpM7yk_2JCNs8YECKfGC3iEpnIVT-NUA2Ui5eirA2mmFmeJORGG1BAnCYXOVBDdjXD2YB3-N2wfAGD8R8b7xmDCE6Yhlp3lpkYynQwgGnnRfkNZXLy8Z-2YaL5CuguSNduQYx7BTo2-yQSCCeLkJ1lKeSoUA2skKmp3Q4ToOpVvs5ynN_QRWngtIrJgPuZrZW6m4beLqqJ95SfB_RCLQ6_bQlLkNfNFNNv-rT8IB0YXUTPULaLzW5Mu6Z8J82r_SdN51moNtLi_RxS9AK5vRr3FkOLFH7xD0EK_WPrgVOdXzsLXojqGzzuJRxWgC2erwDECrih6yahmkrKgEcWnYHLYEjoqPEFf7FmX4G_OjqQCUPmYIl0nHiv3mPN09PWjVKbmovTYjCl1s3OqywvJgh0Nq1bKe2qcI4LggkspjKY_IYhLkXTCgyH0GJLRGBy7fHeLjkRQ8g1be-AFTpvHWt0liZHg3TqxJNntIpsSErjWtLB7nk8YhtElCkmuDMPyQs9Tq5RrYu1QYUDio12OCCRIbHpLY5_ZnymvGeYvl7ZZvbNNZaU99EFtKRkflLIlNV2f0a2vq0FzckJ1l6A9UkGz7gKgeiVwfYYBgYK7Uny10H-OnU2J7dK16AGHWh6fwwIb37Lb4poTnouWSlAN083kpOPjivhsJtz_YbCcg0Bkg4O7gW3OfKXhnzFAJ8uM2RIIMKUwKQxB5idfAXUbpi0XwxProemxOVLOH2qTI06F_xQLVuGcwgcyMqJaAdEZ6N9ipPUhys8sktNgaj6YeaFMiTLu-Y6hqD5CGtHSBloGK3ImV4F4fBL7-H1vjwShRtvMsiB2Kn9wF4I0KhllKe1bLHA6rKyjEY5XhdwDZhhMge9jvAdpTDAjkrm79bAHWI63pW_2c7Jd0Dd4RPotOQHBtKkIpbqy-X9cSRPUkpSo4JKcH1yeVfIEuSVVwhUeoHRlf3eKW-oEJ8sLwo5ZBEzD-HR6J1zBOQem2dH6tDCf7nmz9x2XUSFeljUdBjt0DC-X8gg5x6AkBJixZclby0I0vjVGJ76vQQVCoI1jXchxxutHtHtl1Mti7pEh0gq09mgX0DYkFXCz0Zfuqhu4ZF70I8zNICwIWe0YnfxnNFkvjrnh2JBZDLRSiJJqBvp819SHJmD16uUQWtA1_OhtXuR-o5eo86gwxG4v21BTUcQA7jsh0rdEWajNEK78W_5fNrMX6uQ_GTP8IBXVc6af7viQw14z7JYaCl4O3J2VUe5MxVSH1btSJqD30wG7Et68SeZymXGbnuECEncz8DOZbHq1qc8bi9MRR60o_6w5ro5PivEjCcsintT49jnFA507QtTJ7oX41RqAKY5lF9B7e17KHl-R_GBfQ_B2U74jc92E9cHPiWDIrOmeFNcs3fRNcfTg59dZRdvBOoxGOBoUkQwfmkY4GqLuU_NmUdwC2RUEHNGNThNTiC5ySspi8fizVgGJ2J8M4aYzalN1Ug82GrLLEeRsRc2NqiguYIsTKnLohxXhcIYDhA7KKw_5-Ve-fITZzcWsPky8WWR9kDrZWR1mvg3T2uBxSe5bVHp1ma4NCsKhlVInlnNsK3W_auMV322DnAtwKJjZQXWuPmKy-xBASJzI7PUxcdn-Kj6HwJEhRWGBpenuCjJGewNHU5-7z9xAoOENtbm9-grvHyNj0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsZLDo\"}",
  "message": {
    "!pkd-context": "https://github.com/fedi-e2ee/public-key-directory/v1",
    "action": "AddAuxData",
    "recent-merkle-root": "pkd-mr-v1:ukjCV9E7aCAVKmobj_nvn-1AwTi6Ju21GsVHewiQdBA",
    "signature": "gKpNznpxU-gZ_j1xulur6IxW1YCj1-GrpCB7AWHChOI1Om1eBzVIY3j3zO3jV-aef_ST5r4uhScWD_nfoYcUNKGMeiRchs3o6Xdz2HQXI0xh_uneVvAaTIcGHZ5XxqVk9LZQP60aBqP-jEA3k0qMR3QYSY9ytKA1y6573GeUDAS1om_24u8-no5_qHDxJQDA9Nww_I7qMq4UA6ZnNK6QKX0wQMqhiPD9yhrKMuEtX1n8X9PxRFtIh6qxT1dYwft82C-atGgvgqKZVG2qhMItfmFuv2_XUUQ3BQ9vPGtIUAI82B1M1ije6jYu22s0nAgPIqOw1qnoGixS-ULwH7GwZAuDxkg0N8eMPg-r5Df7sawQAmPQSm8Q_YrkWAV6fkqkQuzxTa5P3Z44EnevVh660U9nxDx29cDfQaUCGhaDDgxvY6IhhflC6yfvX107E1hTgQ-Gryh6UWnG2DRXfTPYpzKnfKCceZEVHXAmR95AohO5XUTRj2nDfjUNuamGeM59YnVr0RqNpvwXzJUO4MarnpQWTOVcG6d8jOmnSVhkEjt7HNLJXB80LX0FGFuh0Dsu0iO60Zp9VdTdr4GS2y6-KLKCs3V_nfQBijXslkbjmqjR06arjCt2qhY4pemZ9MVO-R_sNsfvifLsKAdrSqzUpL0mz55TIExSOUAd0I8aa8IpAxNOnPmBIojpEPTETVmtsB5mbnIuR_q0GOSClQBJy6-d-UJkNyBgTZKTq0RV45CTZgFvKcguofTevkp__v2x8YMTs_xX-htxOexin6z2bsbbDEEDMU7hpkzL_lVTmPZV-LPqPipz1MhZLmc2-Bdf6eDVKaEp8JCQVjKPBZAd8n7aJocDst4TxGjevCyM-IRkjDLJsgMfDDieoRIqHAUz3vFMSlzZVaXjrp5WDnNS1rAUpXDmEayzm8-0qXqkoGHUqLbKuMJPgNt1impYGETOtPKzJACvb6_sId8ihMYp2xQa9HGhImlt_IMrYege5hFiIQJ8wBvm6qKyv-rzOCwsN67ND2laa9-M0qJyb1nfg8qeUgVL-MaNqEkxb4bboaax-Yc7MREyIITmlfl_LWCntLgVu_NzmY2H7UXw8flHkQns9dmIANORyqlC2dyOc7kmCWxd-nX0a9lUT3Jw6SGk_LjYiJQJKhD406fMQKcEYEaZtZuGkLip6GifdOF17QunpOpfpfgN1BQRS7WYqz7EjSSXbFzamhN9Ai--eLcQccvF4HPT4KDSgB02RsvU21ac7tQKASOer_bez4HFn-gnHfb6bo53TLWN-8y8KBP2sUYf6qQYIELxS8cGHOswlzXUrtW56zINx2dol6WGk1pkKQjE38Mowjul26vcPeQ2kFHzTbdbXY3D9GnNychRsXL4Jou_kAVtcyHR6HMouQymq6b8PTZmrZkf_L-0G7yPN4eTOh5aqiBBA7HnFamaDJv5RabtY4D0dC0idsL031lvawhbRwj5KEuzbV5MVG9hXyITX5vALcC5L7GC-Q8y6Kq8jmMlsiHfST2xBOtJVn8HktGconZfQzmhK7qg6oyOrw9PP_xn0KEoN6M9ntiqN9B674LuuDuR39lO8hRaGSSQDKNBS9CbjqRepZmjnUDwDAwHUixyrgMFro46i4w8CUu5SXs8YC_iAU6FE4WFb2bSl-HFwT3MWd7gCx99GWJUWvOxl6O6dxfXA2MBuOayGazSBHdTOnTHh3ZtfHFUtLpK5LoOCxlaFIs79sAg8sxwET08JGmzIHHMCUYgF0bPbvuvg_DPsZSo1aJoqHdQAK8W8fU_4AK2N24OWd6MagRHqNV1GgHUTiUbLG9bgiIaY1bg8Uv6hCLvIuzeDFOXsJGP8B6-OoJtcpKOyQZ7btrzL4KTla1k_kD1StWBWTZQDBwHpa-G_zdP31Lrb4DbL-QBV9TDUrT9T27Sr71-bFB4vNHdI37-dnkrE9ABNr5EVFBsJ03NjKvSrbEu5mz2wP16ZaDAtb_H1Wae0HB4xtNsPYneifzT2AlzngFQgGSS5dXRQNB3Xy0eXLBAhIuhSbxzhW9dXcIcmtr_vbQTAArygDj3N8vhD-ZpujiTHdtvyy3z4Q_7-XEI5R8LG4td4yxSkx-CsYW2a6V_TCPsYMhjdpPhAm3NC33J3MD4K3MHiU-uHtMQzBQQy4StZ1HkHe_LBBNx-2Lkse4kX53bMhP89Pf6LRcVl_LXB6g7ogGxgs_4RGtvQfzVM5lQBgEKwrVBAcWrDV9zlPj2RC6ISjWAPVEBlY6e2WMtrjwO8qGaOW8slKP43XczYX5T8jpNyUCK5GzUVeFjdr7xcX2ghjy8EysxWte4PgSSXD4YXcghxTrDwZG_WM8bGyJGLhQ6qdSbinxPx6xUJcMVOyxzzIjd6CQR--qb5krAupTpz0tLIQJYVEyGOL4WT2XNRxUxxvUl3iAh_1BXECd4BW_Es931ZaRCv9dngnXKGGYRJucScjKDoJa9Q-Y-kq8gVF_IlJw63eaZZNMgwt4b_G5oQswxVnaAe7EOFMxkdAsLj9hB6lHtBcDLxXCVkNcy-U4t8MpRUyeAFMU-QD1a_R-RT0ylWtIVS2smD8fXX0wzF-xMbER_-rg4arlDVD_opbjJdydqstpdU-GkwakKow8qkf8bmigIY8qdG_COUOQhbaCkdvD_rlc6rCULufEWEX1Zf-ZqbJXtfI3p58trOrXKKLKjY0dDFK1sec0psyD0tMKl4VPduq7oWZFoDzKK6onF-cTY9mksoyoiKlr2sfP8qVZm2sX2k-cwRtyM78JicXU1zPRbPZORRZYlPKumrftlgeJSu7mk3Dd_SNGjluxaq5kptGN26JGQTs6dlmWrqwWmk6dp_E2tAb1l9nMNkepQyjfIly6kWoUoRntTsj079-cyqb2QpgyC4_gYTx7sJUEFbiAL0Y3gTcwOfdMtuZY2gfPImJh6U07orpBMPt_5LqAqvcN84jjROhG6owesXVCWe-kmcQWu6ag1GIpKnH8_V6eFWtKTQumMMFgANUBHGx0aXMqsT-13TWJ1VZcyfgLTG15iIMhowS5QsZW9wdxzwodX7S0lrAmnKrVlGkO_Kyslls2MqArHZrDsrK5Q0_ufoe8GDA1jZmd3h5CVwNziAwwTITQ1Nz1FTG2JlcLeTFJWW11wgpWXvMLb6PASFxgvNkBDUlRWXm1vjJWaqcPH2-Lz-QAAAAAAAAAAAAAAAAAAAA0cKkE"
  },
  "merkle-root": "pkd-mr-v1:Io01AlF_FeRiJounhQjty3tsxEKHekPVTd7r_3BHpXc"
}
```

In the above example, dummy values were used for Merkle roots.

#### GET api/history/view/:hash

Purpose: View information about a specific protocol message. This will also return inclusion proofs and witness
co-signatures.

An HTTP 200 OK response will contain the following response fields:

| Response Field      | Type                        | Remarks                                                                                                                            |
|---------------------|-----------------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `!pkd-context`      | string                      | Domain separation                                                                                                                  |
| `created`           | string                      | [Timestamp](#timestamps)                                                                                                           |
| `dir-publickeyhash` | string                      | Base64url-encoded hash of the public key used to sign this entry in the Merkle Tree                                                |
| `dir-signature`     | string                      | Base64url-encoded PKD signature over the raw 32-byte canonical record hash                                                   |
| `encrypted-message` | string                      | Protocol message [with encrypted attributes](#encrypting-message-attributes-to-enable-crypto-shredding) (committed to Merkle tree) |
| `inclusion-proof`   | string[]                    | The intermediate nodes on the path needed to validate this Protocol Message's Merkle root.                                         |
| `message`           | map \| null                 | Decrypted protocol message (or null)                                                                                               |
| `merkle-root`       | string                      | Merkle tree root hash for the latest record                                                                                        |
| `rewrapped-keys`    | map<string, object> \| null | Array of objects (re-wrapped symmetric keys for each field)                                                                        |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/history/view`.

The optional `rewrapped-keys` field maps a Trusted Replica's fully qualified domain name to an object.  
This object contains the re-wrapped symmetric key for each encrypted field that the Trusted Replica is
permitted to persist.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/history/view",
  "created": "1730905988",
  "dir-publicheyhash": "fuzEz1CmW_JkUGv6FKOfpQzZ4nMVQnjpPCVvxzE2e5A",
  "dir-signature": "yy4C45MQi067fTbLsyFS1QTQSwqD-44F3ihytwyk734rrE_4FmWtv_Y8x8v38GnJVSCVxwJcMtC6mFzGk7FQAg",
  "encrypted-message": "{\"!pkd-context\":\"https://github.com/fedi-e2ee/public-key-directory/v1\",\"action\":\"AddAuxData\",\"message\":{\"aux-type\":\"ATPXFWGIhyAXzCn7P-Uf2Y5KG28Yk6rg-qjsrhj0dRpTDw5mofhwnWx0ApiYHfwNZ0tDyNrRqBX3lLailS5sdvRpUkwIgwkojB-EzKg3vKzQibxUcBRcZTMoW05DYj9araX3Prs\",\"aux-id\":\"AVVV8gY_bVH7E4BJc4vdWngzSLbOBZCEpq4qQdqozqTfI2mSRHK1bg3NtUQ6oZt34XEdGo8LttPO4hpQeroaotDBzU8PNIjDZercEdjh5Jb5rEBageABiJxlD7zxp31J6nWKnY2_ZEUMWGm5RYjZ9I94UxkrKx2zH1CtYwv2cMw8-7PPst3wIArhUUw\",\"aux-data\":\"ATkdBpiXZa3Va3d4FYrh-q_-NLcTMLPhuIsujD19laqtA9uYvTZtKsPYo88p6GOOodsGe9Vkk3C_-BFIeVIH1bPBU2q3M_ggEjZ-HC1JyWrKFg92fUQDTxcP4Rf8Ow1lsBoyy9YSxwUXisbIjN4qnvkL7KiXXRk\",\"time\":\"1730908981\"},\"recent-merkle-root\":\"ukjCV9E7aCAVKmobj_nvn-1AwTi6Ju21GsVHewiQdBA\",\"signature\":\"wjnRd_eiO07qrD_Mk-tKEYS34ECLNYKJtqvxmF8cjd7_BMfkO-XpDDiGmKkrhVbENvUjIiyzzHPzT9fQ8un_jkkBXv4SmAfetkXTUdHgEdYZ2xNYVsk53wjxBlzi3qwJbHakTcHky4O0Srp7uxVkf-lOgGGbIs7LoTqSDMQeSzxayaTIF577DlGsR9CTMusmXM7Km5mUyQvTaoEbZO1KXggx70zpVB1dPIqfJdIyPmEWxmrApYbssjWa7q3d4b_siqCOx0rbcVx4iWAZC4R9muQBaL3JZ6hP_6ojzS1G7eAINcc7sNivIg3MS6hSz1FzjvG-2PCnrAdNjoQKnNcc34gq4EXFnsVHQ3EZfk0utSi8O5jmwdP6XB63cPQza6Vz3q0m3wKu5tmVznwwj-LC9j9HjCC6EahT4AIxr-yGLVBKiefK8hB11U1gKjXVn7QFEDRo2H535NLN8PocETrtV4jFSrl7qHrmRi6uMlxLy8KXPIw1XVTuJ8eVoVP0il-SCQg7y7idyJg5o6vqhblhIEp-Zwz3d7ecYI8VIIkXBAjzu4gK2u5jb9av49Dv2sf87UxKL90VC8MiWjZiC53odxU866n3L8svjZYFEILUZTzlRkoG11Bjdhdx8rpqcq6RRGCXxQTOGxcyoJ2oUveEIxTZsWpSIJ4qW2MmSvhypwXV82e1xAGvNAMUQNZrvjNbweaPyImHi_Txf0AY1nNiiykhz7avwxix_u8fxrAdWoBJIM2nLo3JZsZ6nEfBpqUEU2nXBNpmhDZubVOG1xeSUsQljmxTErCIRuKJsIn3m-I-LCBl90gut5go2MS08evPV1qef4SWvkib7Ui6dqRT54x5BBZ9dwhqfhsHGBd-3dRNTfjHt_h2vfIEvOjlt_BIlPPZ4kTJI9YO-kk_uY4eSxv6hkONO9yYb7IhG1fpJ70cGJ4613H3r83fTbw_BgSkkl1S3grlU_Ket5v_ZbfxaPkUv5SPHzSy3Jkdtb6S1Nxnt51H-67ER9v55zpGDmBuYNsc7jjJWe1ZwclVPpguYfFEiTIcYbUxFXNyiUlh5_0xpISegK_702ZTpwTn4xKI4elFOI-QYv-CzZmPSg99G6hG6ofms2_xGHs0Cy2UBNWJSuyxN2fSKXOThIPq84MQzGmktRnaFpt7fZHoY6q9P9CJbZdHlmH1kpsl3TSAH8fGKhlcLK9FEutRpMGcN8ZNYGhcNu9aqCz7MB0E7IXBgokfPMMC0qaz5KpGw5S8se02AEISgrJ82MjL6p0v95EAVIJvHMZOzthVGlT_4RAgAlu5mPB9ILqPKASZqZ4oWqJ8BgV6WCvj4OP17yAyu-Mn57G5K5lrnFPWOS1a4DRA7r7G_v0V-P6jSsu_v5qTIC2N3hYwGNGJYyDDzPZkYkNngMaV8FM_FUp_H0_LYjMtftKLsazqVSDjIGP7qsSMl3JlKoah70Tstg2zLf_5ux5DebzDHL_G7cObYfkprh8LtYyo5ER4dN8JEUvivFCdAn_BqfmisLtXlyqfWrBzKEnPE3RS0pcq13beayucvcvCdCxTKMbXAovx0RD2MXcOkLfoVGr_-37E_FqHs5Isuc0UBWTryYTlJ2Lz4xs6S3Acts0OUAow6FlxFlRk1Y85S9inR1tf_O12TskMMesbWZgJiMaVWhIL2IQ-bfFaAZshSMm1xr8OG0kX3rXHeFZVjrqeT9boQE_jGALMnbktbf0s5lb4GrWmP7e-_B1XrGgCBsu7x-c4llPJ1K8CtEUyvlDZtPkhvtKFpy5_eeCvVuwjmrvgoTxFxng9--NP3vCceYkQaNjio1UJPiUI34HYmGASz8JR2uFtoXs9WKdAcc6NIGzEFGIZ0AEUo-XvPbVRZVmhTfx1XWIfWoKZ65QVgMgUxoD6SaGrMp0ZCQY4lAgfRdgIa5O1XkzA1r6ADSN-fsEwV1LOg_A1oZg5fPwGWoiJAZdnPG0uCEicsMM_R3epFMgRtkbq6dbdjQyxvz18TJC6q5ScmPNJCV50zEpKIDdZHCVOW9fuYYMg1xayRdelJYrUjMvwSArUBD1qW-22Bul8zOTVFDTCXupMAqv4maU_MY5zLFQOm6zp5KGqg54TCU7ncvKaikIFFVMCgMh6TxEjWAAQ6JP7QYrE83OfZlhf3kFa5OMwr67iw92h1FH40J6fKgJSnamTQtZmNbIM-GAbGFoxz9UuJD7rNpLs_cqhUPi5DNcLX7M1j15MuV4JCs_EsSGfGuHIh4u2eit1m7WnVlAJN5UqK8ptX8ppyxlRBC0ncnJ0yIaWE4v4j2kD8Ap8VDBY9IDhB4-sTDhK6r2Fm4oczHXpB3ZGCTWWn9b_vRQHghDCQMzR8ZHmV-45wQI_bRCBjzZl-iRaw-Q351MPwoJJIVMG70si_kSXpPJIHj8W0MRc2KpNb5zc3QcsGs_VEJ3wvkbncIa6ih_1QPgGrbYvHYkHgZg_ku7UbUbGU3xcIxTBIdOc0Shwifh_sd-0OR5hftaRs9UIHqfqLSLx4zUmqQkCCV8imxN45PfLNhgrBWoRylnn7jNkehihrbaGb-6oCzYdTtrnjelYbZZ45lL4pKQqoywg5PV2vadNHoXv4bQwg7o4lJSs6bRNzMhutOEVMpbunvYw99GNerDWz118xXfZdKoGvxEMdkYdFn6LXyNgCsod7zDqe_l-j4Xb8g2n9LICf7WpRlslM6VTOX993zYwfCL55_oAVuQfEoo4_f8jh2mA-GECuzU4nboKntaf0Kr8VY5id4iD4ud00XHAFtMyYjT7alAmC4V0uuUNXg-R0vlkq01pX5o6XvCVQtY6IhJbYjjQgiK_fZawRlx6_XS8mN9Z5eHSRDp3H0BM0eLkkQfhryuFZkDub1md4uTv0Ee3Fh09tgX5Qc9X6vExzqQaQqBoVIesl_jfYNXCJztx6bZYsDUl4ZVbpy7cPxwxhm_b7Tz-GVUW2t-uS5sVBRdEidPKxdo_V8xuy58lC1AQhbsPbYok6szX9UxZOBpM6WqPp1XAmFWcNZb3G190CrecW2BbeWQMtccErRVtl7_a_gDrB8EkAiwTklx7iDoSXnog2gUnJYlxwkAzm_pVrtuxQmJDidgpHKALDRYaS1thd3-qrsHH0d31FiYsPEportPV1_P6_wYPICQpOj5NUV9ufpCWmJmaqbu_ws7h7_IGDxdeZGV4i6m4uuHv-wAAAAAAAAAAAAAAABAdNkQ\"}",
  "inclusion-proof": ["w3N3BU44g4MLC-sDGSzr1nJO9jmZfh_yq1bhpLjjWmo", "MMh4YxMTJLUW5m-6TuyfVhL3bxPF5fnXKbajEVJeO_s", "5Oagf2KpIxEschB1bjyUCG9E8ap_7chIQFHyU4yJy1I"],
  "message": {
    "!pkd-context": "https://github.com/fedi-e2ee/public-key-directory/v1",
    "action": "AddAuxData",
    "message": {
      "aux-type": "test",
      "aux-id": "ntwVcdQXw0x2U8iBy78jFgv7zs2wipBRIYv9qz6KS0Y",
      "aux-data": "this-is-just-test-data",
      "time": "1730908981"
    },
    "recent-merkle-root": "pkd-mr-v1:ukjCV9E7aCAVKmobj_nvn-1AwTi6Ju21GsVHewiQdBA",
    "signature": "5Z54GznrkHCay1anC53UyamHKxNZhtH58bRCuY_IKocS6ayQXIC_fmyy34-fM_Q_E-bE-rrwFS1vyxdmEnrmRnhuPQJQm9lya1slLgbTcPrVXPM0961XfDE-Bz7diASW1aXAxVZAWIlu5tn7yjoa4gHSGpvYfrSFI55hP1OAfNIaCZ6LxFKpXyB3ESRnzLsHGjqTO2q-heWC8yJJvQILFWyysjyxJKlF8rTP6Qav-VVRE8B9rJES2fWgvQNPfKERXbhoAxIG9NKizC4tA51mdagWVT_dM0xFrG7BklkjM-00QyMmB-GYlFcVUGH6VT_mWRkIgXHHiM5BYyAzgrhoLTU0uJXHQFuDRRv6iUtmJ5-EAIxZwKAc1lYqZzOAjHLNPL50njmnbXq6JIy9gBj8BnKGRTZ0cmJKXn-mTZHaXcWr30LyYf8B8rNsCJFf9O7DB01VfawuC5GiYwrRJROERlPAJWN_KgqvOXprGgFhFhLMCQfg8C7jpZzcG2INZaK4OdBGrvJS7bdQddzvQ8A9V3BzX0pZDxTF2KtIIoAHqLbcsjzxHurb40NVtj2GdGgeVKoiYUIUjcJHg16B0HYQ-MVHeEEKUfQzKa03IxJ8UqW_SiE7syFqFRHM_5ofbyXhwTXT3mivPrC01RIexm-2NSFDRkBGpLuBNmUtsY0Dx7n_TCrU8bNDIqZ0Gmz6NwVdNsqJ-y2KiFyAwRw97bSDm8Opk_lmcL4SYLx2oxCU0coQ7YUcOiPxugjbYsrtsSq2u91MNoSRLB3N_LeQiYeL3aKDCUg039-dxSzGAFLtVbyVI9B6pu5-5Kiw-hjZfpb462lGZpv9kYOBHGNdzwJpLsXGu0bdNuRXx3ZZA-IubiD3nZzOoCe1VGDFZPkRGCLkBkJ3JIzhlzbk6pz56ZEB0rVluOVU_D-NJwi0FO2J_OoRCFKT9pIJtoUGzvcYO3BeXJzaMr5X3TEmtdiWdSGpmOGp1_MAH18ikYE8XiM4QLVZSpoqz39fq9Vn6d9pTd-iAIc4JbF3mppkJHR3HW9uEVNIJbeCuRfpNLHEjGnl6InpPH-nirWwuILSfKgf5g-OTTxUulnG9ZPVmDDMfC4au78PwcXimbP4SKmBwPYW5g9uDVe6H7irSrqSBdR4op0gkCb09i80JVCW3Vqw17rlCvhaL-Vews2MT49n6F-XxOG-dBAdGPQp6FjPW0LTyHmSFjpni2YkhFgESvyEabZYSbArCWpH69jDBUW8nv_0xOYokW9RWY9cEascjStpspMxN2FFRYWgW8Tua-JRgnNsDYuwPG8YIkM92hVuE_B1aK2LgSJdy7oXSlwc90vR5p62rKmWVC2XmAz7IMogL-gFsnkcNQmdFe9VcNVeY4JoWRX5EflvtXNAzCPXVS0mytY0SyAxyH3OMnxg3PJYqQEexFJtmLcEytKPYkgp4d6ui2EQ2oAypgcqFqiHj0gVpoqMg-FLEqLow-MBkHNhq7ZCPXny6Aj9ZFxSrHH6IMpkAYQRHz2CBP25X3d8ApRbo9_8-yPSVJZAL_QvuKBKdAt-3hXxrylUX0j65K6qD5p8SQGCiajOZVlFc__3V4h0JYNNVbXxq2JsRZG_hVPJGEKr9em3Es6NW-GF2uk-3sv89wYp5I2slrdMciUojxHqpXupbuC7qG47MmMCg6gRXI6rhxfwLDGWfVumProyWhnEP1LFN_2gJ6VsMMoVa6mpJUUpcRbDTKru0xndnWoFDFMWmqaCvxypha9-qh6C9K5TlZFBS1kE4oq6tU9kxSdButp7oKsM6rVDh2DRMTB3-W_KrJtSWGMWrBkD5i73WiRb1-hSbwBdde7ynl22CL2jEfYFfOANxoAwV2u2VeNc3MszFQhQ1sLAgHgkyEaCQ1aWcfwn27SzJw634CFlOflJMDoriMraH0QUprYpjBaO6Qo5xkCsprTXg_J4vz1-XIVvibDveM9b3pZublFud4eBRJg8sgzUvP_y-NveV6Y7K8LcG7roXhUtzjx15h6_jgE_9ecrvnO3use4qlmwsb3KUBDZWndrIUtqVEfP3gf5GbjU7adKWK2AhRiOwd_rmLlZn5aRg6INadWMJBIas_12f9CoO5UR_cbB7VA_xEQvP_nVxateZ3t1PhpETQs62PYYNgaXnmldmlmxJW48U1lgVax7gUfHzlHqM5nL9YHOkekgrTQwHhRBt7cAvWXJ1XGBqSZj7ImVNWaCZCKzeDOGxoWtLmw5Hj8cWkJ5KAR1kYc18VWD7IijJ5U-S0BdTLUx_9acM58gdjZ_0l2No6FRB8y-0LB_lgbf778ySCthUca8Ylg-GFi-AG7cQ5kvNBzXsagOkApyqufJsw1CKhxfYbC8VpLJat673juJZjWCBO6JbdiJWxsgf1hvhrqI5ZZf_SPc4e9ztiJciomRXMCBJjvseJXnkh6PDzwEfx9DGkX9nqElazEmmc1NrzC8P7FViPC7vz_yRS7CbUcSDLf_ks4agfeU3iRAFnJT2nzMN6-gmDZ2PtQMKOWD5mLVCFm4N_yxtiu-RT_6IcpwTNNUYN1YpkOVUbPo6AjN_yxHfWkyLTcXcyFstMlEyC7c9KiblMeAYNzPcjADJ7_lfAyX0N4tlhLaM3NZi14e5uIR5IT0T7GTeX0ZQA8vQ5weVPh34wU515_keU2Cr-iK8CavoVXuMuF9qqWVFLz9dG7AdDX-Q18K8qOOxnpSoJrdoKYWdXPXK_x63YzNo-tz14902Bz7u6z4hxS3LQm-as15gn2Fb2DTSTC8ZGxVQDxPrO8nAi1XM8AnOVS5P5u89lEb8Ff5VJIea61NFQ7Mnu4-E6SB2EKcQHwO-0SZiSn0fuSZBGa4ZPeZCfYT0kGW6FSaX75WQnIGqWg7N6MrHVnzIpusPQw1u2neDNV5DnzWswt7pYlmhtKio9qGgfQe4mT1AtXHATLNaAflUD70vwnOkRO_7_S4wfast0Pk6xmhrtYqQ3hHVAJwS5S3cmXfQynweT0SiADEwDCIFJQ_gVabGhil9u_WtOi8rtXeSgkrWgAjUaguSEhFLuef6BJIypRg_94jmJO53mJp1C9a2nUTVK1kNsD3NXXQxW5rNaYj2iR7-cMeJCwvYGxvfqHc6RYhNFVkg4-yvsDBy9TW2OHkFh5SVFhphtPW-A0iK0pvd3yLkba8y_P2-_8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAscJjY"
  },
  "merkle-root": "pkd-mr-v1:Io01AlF_FeRiJounhQjty3tsxEKHekPVTd7r_3BHpXc",
  "rewrapped-keys": {
    "example.foo.bar": {
      "aux-type": "<hpke ciphertext goes here>",
    }
  }
}
```

In the above example, dummy values were used for Merkle roots.

#### GET api/extensions

Purpose: Lists the [Auxiliary Data Extensions](#auxiliary-data-extensions) supported by this server.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type     | Remarks                            |
|----------------|----------|------------------------------------|
| `!pkd-context` | string   | Domain separation                  |
| `current-time` | string   | [Timestamp](#timestamps)           |
| `extensions`   | object[] | Array of objects (see next table)  |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/extensions`.

Each entry in the `extensions` array will contain *at least* each of the following fields:

| Response Field | Type     | Remarks                                 |
|----------------|----------|-----------------------------------------|
| `id`           | string   | Unique.                                 |
| `version`      | string   | Version identifier. Extension-specific. |
| `ref`          | string   | URL to extension specification.         |

Extensions **MAY** include optional additional fields, if necessary, in the above table.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/extensions",
  "time": "1731080850",
  "extensions": [
    {
      "id": "foo-v1",
      "version": "1.0.0",
      "ref": "https://example.com/v1"
    }
  ]
}
```
#### GET api/info

Purpose: Retrieve basic information about this PKD instance.

An HTTP 200 OK response will contain the following response fields:

| Response Field     | Type    | Remarks                                                                                          |
|--------------------|---------|--------------------------------------------------------------------------------------------------|
| `!pkd-context`     | string  | Domain separation                                                                                |
| `current-time`     | string  | [Timestamp](#timestamps)                                                                         |
| `actor`            | string  | The specific actor name `username @ hostname` that accepts Protocol Messages via Direct Message. |
| `burndown-enabled` | boolean | Does this server accept [BurnDown](#burndown) messages?                                          |
| `public-key`       | string  | Public key used with HTTP Message Signatures for PKD responses                                   |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/info`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/info",
  "current-time": "1730909831",
  "actor": "pubkeydir@pkd.soatok.com",
  "burndown-enabled": false,
  "public-key": "mldsa44:9qbpSqCbRaxZIAG1L3mfo0tZ_pbnWYzUl975rugVU5ZKvnkWrwkrJOV_PnEXSztzlWESGZ3bDg8xuWVB8u7hMuWh5omhcC9f1DhSnLdneYastGssyGiyn46J-eHbcWV6p6MEQ8oN5O_MbHSlcVz_khvsrYyVN81VaNC_tg7DCwWUjqchjGHf6IZvlVsm3buXkzeH5GmpDzN7rDHIQ-Z_yz_o_EONwQDnwE71zjJ3Yd_JenhL5kvEi1v9os-SgR53QcyDG6C0CGR7DjOxNT2avGI42q_qIc7o6lFqmDJM3IwgZvrd44cnlnhEqLPCHOxOsefRuAK3ntURGX4iZoemulIkQ5nDZF74jrxIp1NeKGohrJlyt4T_apZkJlO6RfZVR6gh__5vnm2DY1N84lwPQohH7w_B6_uzGqi1tP65uCXq3eNIfHC06cY5GlM1KRzmkoM64tPybCrKWH2dGMWFZ1sS2fAD1MbC4H9Y1AJmuE0-OS8JA9h-nxdcANk_0cqT88sGuq8VeW9O9PN0jJ5Bt0wmescG5WfG2Xh7RfKMvcHTFjwTE__Li_ar5l47x6P3tyknNAfcVOxvAkraP6Q0-H3N_xCI3IFAs-DdCG-0K3LotxInvluBrOrFfZIy3EtLUHzRp9SPU0JOrMtPae28sgTXH5DCdjzXwtONDVuR1wiZpgMEbgdpEZ6W_suC9MA7SWjeYJcy3C_LE2coJYLnARnhf_yEdXiXizgw2WjQw1I-on0mBF6U83SpVYQsbXjYh8ksmbXxRJ06dTN_7JexNTvlTrb0eWxc5IfBHynftzj0DdqSiGveyjkQfYZbmqV5X_xN6dymBnGXMfrn1-Viohj6F57s_wOZm49SHWUxdg6ZWrdvoGq3D857yXVGm3fHDVWM2ZLYHSIpnKgFPMLwF1BuMNEpQfDCF3FcoyjycpTOVhpfOm8N_ykKSp6QhAytJmQ0h1wLl61a7FI-ILr9g6pjl7JuObg2NelPt5fZInN8MjDlaQTTuiZCi1GjftNmSwnMv368h9F4haaAdD9OJnsADdlN48b7dUqPN-wo2lZ6X_3CWGaENJag9nhg1SXwdQIp-EPaqHYet30QsWh8LH3BxPfM9vY4hGm8BkLXWScncOg0CXOypoIPCbDT03_jvII32gScw7nn7vD_PCMLuwTOieid9cmZxJSBBsw7SDO8jlcYGsgRpuI-cpoXEGgEF-caNH_-CewmnuxcY1qShQbtDtqLVrz7lllFDmekRhtUnJo3tHaYk7gXl3XuyB1OSNFMuuk7fs_G_MrReydzWkC28LUudJXb80HDkZY4LJy0TkuCiPeZ0CVG2Xd9EdQgws6k_Q3ev0KdbYyrTbnfwPzKluiFSSjDZaf3UkLh0GwVGyYrinAH9jbrH4w6v1VMxK4e1i0ZCrQxJDJ6OhUE75D69KlV1_dL_wW3HZhluHtH4EYYbjMYmzvY6ZC7EMgMmoTP-1DIG8NUoiQgb4O-g_22sF2pX-zrYacFTfLCCueRgAy4DbwHmRFuWtuezx7pmnD03s5n4p1MYkEm2i7H_j3bgovG_jo6oyHG_0IcifBl3yG_1REdhQyL1_vlxEk_DemT9_zmgPNAC5EFbq0JbgxlCN30n92COdgyPyrPo2pJ3fRdM1xUCeZoLnmbN3Fc4Dcm0bt6ohABYWqNOyQPWSExuWS29KbZj4NP4Qi_P8KZZMlkS9KqwjbuCdPMfVrJeKRQy34Fy0PR-FmfFkF30Q",
}
```

#### GET api/replicas

Purpose: List the other Public Key Directory instances that are replicated onto this one.

An HTTP 200 OK response will contain the following response fields:

| Response Field | Type     | Remarks                            |
|----------------|----------|------------------------------------|
| `!pkd-context` | string   | Domain separation                  |
| `current-time` | string   | [Timestamp](#timestamps)           |
| `replicas`     | object[] | Array of objects (see next table)  |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/replicas`.

Each entry in the `replicas` array will contain *at least* each of the following fields:

| Response Field | Type     | Remarks                                                            |
|----------------|----------|--------------------------------------------------------------------|
| `id`           | string   | Unique.                                                            |
| `ref`          | string   | Canonical URL for the other Public Key Directory being replicated. |

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/replicas",
  "time": "1731080855",
  "replicas": [
    {
      "id": "7k18At1PNkUmWokYbkpS5t29ZPWQASvg2dWXaFiOnac",
      "ref": "https://example.org"
    },
    {
      "id": "1jrlXOicceUMsxs1c5F1EbVPvy1CRWgH42k_UrMceQg",
      "ref": "https://example.org"
    }
  ]
}
```

#### GET api/replica/:replica_id/{...}

Every replica URL will contain a direct replica of the original Public Key Directory's HTTP responses.

For example, `api/replica/7k18At1PNkUmWokYbkpS5t29ZPWQASvg2dWXaFiOnac/actor/:actor_id` will contain the same contents
as requesting `api/actor/:actor_id` from the original Public Key Directory.

Thus, `api/replica/:replica_id/` will contain:

 * [actor/:actor_id](#get-apiactoractor_id)
 * [actor/:actor_id/keys](#get-apiactoractor_idkeys)
 * [actor/:actor_id/key/:key_id](#get-apiactoractor_idkeykey_id)
 * [actor/:actor_id/auxiliary](#get-apiactoractor_idauxiliary)
 * [actor/:actor_id/auxiliary/:aux_data_id](#get-apiactoractor_idauxiliaryaux_data_id)
 * [history](#get-apihistory)
 * [history/since/:last_hash](#get-apihistorysincelast_hash)

The `extensions`, `replica`, and `revoke` endpoints are not mirrored in a replica.

#### GET api/server-public-key

Purpose: Retrieve the public key to encrypt Protocol Messages (for use in HPKE)

An HTTP 200 OK response will contain the following response fields:

| Response Field     | Type   | Remarks                           |
|--------------------|--------|-----------------------------------|
| `!pkd-context`     | string | Domain separation                 |
| `current-time`     | string | [Timestamp](#timestamps)          |
| `hpke-ciphersuite` | string | See below                         |
| `hpke-public-key`  | string | Base64url-encoded HPKE public key |
| `hpke-key-id`      | string | Unpadded base64url of the raw Server Encapsulation Key Identifier |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/server-public-key`.

The `hpke-ciphersuite` string will refer to an [HPKE cipher suite](#hpke-cipher-suites).

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/server-public-key",
  "current-time": "1730909831",
  "hpke-ciphersuite": "X-Wing, HKDF-SHA256, ChaCha20Poly1305",
  "hpke-public-key": "base64url-encoded-1216-byte-X-Wing-encapsulation-key",
  "hpke-key-id": "base64url-encoded-server-encapsulation-key-identifier"
}
```

#### POST api/burndown

Purpose: Accepts [`BurnDown`](#burndown) messages.

An HTTP Message Signature **MUST** be included on the request. 

**Example Request Body**:
```json5
{
  "!pkd-context": "fedi-e2ee:v1-plaintext-message",
  /* actor here refers to the one issuing the BurnDown, not the target: */
  "actor": "https://example/user/bob",
  "message": "{\"!pkd-context\":\"https://github.com/fedi-e2ee/public-key-directory/v1\",\"action\":\"BurnDown\",/*...*/}",
}
```

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/burndown",
  "time": "1730909831",
  "status": true
}
```

#### POST api/revoke

Purpose: Accepts [`RevokeKeyThirdParty`](#revokekeythirdparty) messages.

The following HTTP request parameters **MUST** be included:

| Request Parameter  | Type   | Remarks                  |
|--------------------|--------|--------------------------|
| `!pkd-context`     | string | Domain separation        |
| `current-time`     | string | [Timestamp](#timestamps) |
| `revocation-token` | string | Revocation token         |

The request context **MUST** equal `fedi-e2ee:v1/api/revoke`. An HTTP signature is optional and, when present, must 
verify. This endpoint has no outer actor. Validate the timestamp syntax, then construct the Protocol Message `{"action":"RevokeKeyThirdParty","revocation-token":TOKEN}` using the submitted token string. Only this two-field
object is committed. The request timestamp has no effect on token validity or replay identity.

If the revocation token is valid, an HTTP 200 OK response will be returned, including for a previously accepted token.

If the revocation token is invalid, an HTTP 204 No Content response will be returned with an empty body.

In the HTTP 200 response, the `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/revoke`.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/revoke",
  "time": "1730909831"
}
```

#### POST api/totp/disenroll

Purpose: Remove the current TOTP secret stored in the Public Key Directory for the current instance.

The following HTTP request parameters **MUST** be included:

| Request Parameter | Type   | Remarks                      |
|-------------------|--------|------------------------------|
| `!pkd-context`    | string | Domain separation            |
| `action`          | string | See below table              |
| `current-time`    | string | [Timestamp](#timestamps)     |
| `disenrollment`   | object | See next table               |
| `signature`       | string | Signature of `disenrollment` |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/totp/disenroll`.

The `action` field will be set to `TOTP-Disenroll`.

The disenrollment object will consist of the following fields:

| Request Parameter | Type   | Remarks                                        |
|-------------------|--------|------------------------------------------------|
| `actor-id`        | string | The Actor ID that produced the signature.      |
| `key-id`          | string | The specific public key to use for this actor. | 
| `otp`             | string | One-Time Password (see [TOTP](#totp))          |

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/totp/disenroll",
  "success": true,
  "time": "1730909831"
}
```

If there is no TOTP secret enrolled for the instance, disenrollment fails.

If the TOTP secret is enrolled, but the OTP is incorrect, return an HTTP 403 error. This should count as a penalty for
rate-limiting.

#### POST api/totp/enroll

Purpose: Enroll an TOTP secret for the current Fediverse instance.

The following HTTP request parameters **MUST** be included:

| Request Parameter | Type   | Remarks                   |
|-------------------|--------|---------------------------|
| `!pkd-context`    | string | Domain separation         |
| `action`          | string | See below table           |
| `current-time`    | string | [Timestamp](#timestamps)  |
| `enrollment`      | object | See next table            |
| `signature`       | string | Signature of `enrollment` |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/totp/enroll`.

The `action` field will be set to `TOTP-Enroll`.

The enrollment object will consist of the following fields:

| Request Parameter | Type   | Remarks                                                      |
|-------------------|--------|--------------------------------------------------------------|
| `actor-id`        | string | The Actor ID that produced the signature.                    |
| `key-id`          | string | The specific public key to use for this actor.               |
| `otp-current`     | string | One-Time Password (see [TOTP](#totp)), current time window.  |
| `otp-previous`    | string | One-Time Password (see [TOTP](#totp)), previous time window. |
| `totp-secret`     | string | HPKE-encrypted                                               |

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/totp/enroll",
  "success": true,
  "time": "1730909831"
}
```

If the TOTP secret is already enrolled, return an HTTP 409 error.

If the `otp-current` or `otp-previous` is invalid for the HPKE-encrypted secret (or if a decryption error occurs), then
the Public Key Directory will return an HTTP 406 error.

#### POST api/totp/rotate

Purpose: Rotate the TOTP secret.

The following HTTP request parameters **MUST** be included:

| Request Parameter | Type   | Remarks                  |
|-------------------|--------|--------------------------|
| `!pkd-context`    | string | Domain separation        |
| `action`          | string | See below table          |
| `current-time`    | string | [Timestamp](#timestamps) |
| `rotation`        | object | See next table           |
| `signature`       | string | Signature of `rotation`  |

The `!pkd-context` field will be set to the ASCII string `fedi-e2ee:v1/api/totp/rotate`.

The `action` field will be set to `TOTP-Rotate`.

The `rotation` object will consist of the following fields:

| Request Parameter  | Type   | Remarks                                                      |
|--------------------|--------|--------------------------------------------------------------|
| `actor-id`         | string | The Actor ID that produced the signature.                    |
| `key-id`           | string | The specific public key to use for this actor.               |
| `new-otp-current`  | string | One-Time Password (see [TOTP](#totp)), current time window.  | 
| `new-otp-previous` | string | One-Time Password (see [TOTP](#totp)), previous time window. |
| `new-totp-secret`  | string | HPKE-encrypted                                               |
| `old-otp`          | string | One-Time Password (see [TOTP](#totp))                        |

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/totp/rotate",
  "success": true,
  "time": "1730909831"
}
```

If there is no TOTP secret key enrolled for a specific instance, return an HTTP 400 error.

If the TOTP secret is enrolled, but `old-otp` is incorrect, return an HTTP 403 error. This should count as a penalty for
rate-limiting.

If the `new-otp-current` or `new-otp-previous` is invalid for the HPKE-encrypted secret (or if a decryption error 
occurs), then the Public Key Directory will return an HTTP 406 error.

#### POST api/history/cosign/:hash

Purpose: Allow witness co-signatures to be published from third-party auditors.

The following HTTP request parameters **MUST** be included:

| Request Parameter | Type   | Remarks                                          |
|-------------------|--------|--------------------------------------------------|
| `witness`         | string | Unique identifier (e.g., hostname) for cosigner. |
| `cosigned`        | string | JSON-encoded and signed cosignature token        |

The `witness` field will be used by the PKD server software to lookup the public key to use to validate the
signature attached to `cosigned`.

The [signature fixtures](Test-Vectors.md#signature-fixtures) include a complete request and witness public key.
The signed log URL, tree size and root must identify the same local head as the URL parameter.
See [Cosignatures](#cosignatures) for the signed encoding.

**Example Response**:

```json5
{
  "!pkd-context": "fedi-e2ee:v1/api/history/cosign",
  "success": true,
  "time": "1730909831"
}
```

### Gossip Protocol

#### Gossip Protocol Background

Gossip Protocols ensure consistency in distributed systems with limited interactions. We define two mechanisms for the
Public Key Directory: One active, one passive.

#### Active Gossip (Checkpoints)

The [Checkpoint](#checkpoint) Protocol Message type defined above (which allows one PKD to commit its current history
onto another PKD's log) is one type of Gossip. With Checkpoints, the sender informs the recipient of their current
Merkle root, and it is logged in the secondary ledger.

If both Public Key Directory instances are independently operated, this allows third parties to verify the authenticity
of the PKD that sent the Checkpoint.

This inter-PKD mechanism is a **push** from the Sender to the Recipient. It requires an explicit action on the Sender to
perform. This also requires the Recipient grant the Sender permission to publish a Checkpoint message.

For completeness, we specify a permissionless, **pull**-based Gossip mechanism for replicating history from one PKD to 
another. Care is taken to maximize the availability of data without preventing 
[_Right To Be Forgotten_ takedowns](#message-attribute-shreddability).

#### Passive Gossip (Mirroring)

Third-party software and other Public Key Directory instances can be configured to stream new Protocol Messages from the
target PKD instance to store locally.

The encrypted attributes will always be copied onto mirrors.

Mirrors **MAY** cache the corresponding plaintext fields from the source directory, provided 
they adhere to the [cache invalidation](#mirror-plaintext-cache-invalidation) specification.

Replica instances **SHOULD** provide [witness co-signatures](#witness-co-signing) to the Transparency Log that
the source PKD is built atop.

##### Recursive Replication

In addition to direct mirrors, Public Key Directory instances may choose to recursively replicate all of the replicas
hosted by another server.

```mermaid
flowchart TD
    A(example.com) -->|replicated|B{foo.net}
    B --> |replicated|C{bar.org}
```

In the above flowchart, `bar.org` is replicating the history stored in `foo.net`. If they opt for a recursive
replication, they will also replicate `example.com` by copying from the copies of records hosted by `foo.net`.

##### Trusted Mirrors

If the source Public Key Directory trusts the mirror's operators, the source **MAY** republish the symmetric key used
to encrypt that Protocol Message's attributes, encrypted using HPKE with the mirror's latest public key (i.e., from
their most recent Checkpoint). 

These HPKE-encrypted blobs will be cached and appended to the `rewrapped-keys` field for any record that has not been 
wiped.

Key rewrapping is not recommended by default, as it would allow the replica to decrypt the record even if the source PKD
received a legal take-down notice. Instead, it should only be used for mirrors you trust to respect when the source
has been wiped by a legal request, and purge their copy of the symmetric key in turn.

Trusted Mirrors may serve as a form of fail-over in case the source instance is inaccessible, as a mechanism to reduce
the efficacy of Denial of Service attacks.

#### Mirror Plaintext Cache Invalidation

The replicated ciphertext **MAY** be persisted indefinitely, but regardless of the trust status of a given Mirror, if
the mirror has access to the plaintext (whether by caching a copy or by `rewrapped-keys`), the Mirror **MUST** 
occasionally attempt to verify that the source server has not deliberately wiped their copy of the symmetric key. 
If the source has, the mirror **MUST** do the same.

When processing a request for a replicated record, checking the status of the upstream record is **RECOMMENDED** if it 
has not been checked in the past 24 hours.

If the source is unavailable, the mirror may defer retries for up to 7 days. After this grace period, they should treat 
the relevant rewrapped keys and cached plaintexts as invalid and remove them. If the source comes back online, the 
mirror **MAY** re-cache the symmetric keys and/or plaintext.

### Tlog Integration

The Transparency Log is the transparency system that underpins the Public Key Directory design. The tree stores entries
in a `tlog-tiles` compatible format.

Each entry committed to the tree will consist of the following:

1.  A SHA-256 hash of the canonicalized Protocol Message.
2.  A ML-DSA-44 signature of the SHA-256 hash, created by the Public Key Directory server.
3.  A SHA-256 hash of the Public Key Directory server's ML-DSA-44 public key.

The Public Key Directory Server will maintain its own ML-DSA-44 keypair for this purpose. The following example shows 
the fields of an ordinary signed Protocol Message committed to the Transparency Log:

```json5
{
  /* The version number used in !pkd-context may change in the future: */
  "!pkd-context": "https://github.com/fedi-e2ee/public-key-directory/v1",
  /* The action, such as AddKey or RevokeKey, goes here: */
  "action": "",
  /* A recent Merkle root (if applicable) for a previous message: */
  "recent-merkle-root": "",
  "message": {
    /* 
    The actual message contents required for the specific action goes here.
    Its contents may vary from action to action.
    */
  }, 
  /* A signature calculated over "!pkd-context", "action", "recent-merkle-root", and "message": */
  "signature": ""
}
```

Note that `key-id`, `symmetric-keys`, and outer HPKE padding are deliberately excluded from the hashed message.The 
ordinary signed record **MUST** contain exactly the five fields illustrated above, serialized using `canonical_json`.

For `Checkpoint`, omit `recent-merkle-root` as required by its signing construction. 

For `RevokeKeyThirdParty`, the committed record is its actual two-field object (`action` and `revocation-token`), with
no invented context, message map, or outer signature. The global context check does not apply to that minimal form.

For version 1, let `message_hash = SHA256(canonical_json(record))`. The PKD signs these raw 32 bytes using ML-DSA-44
with an empty ML-DSA context. Let `directory_key_hash = SHA256(raw_directory_public_key)`, without the algorithm
prefix or base64url encoding. The entry bytes are the fixed-width concatenation
`message_hash || directory_signature || directory_key_hash` (32 + 2420 + 32 = 2484 bytes).

The Merkle leaf hash is `SHA256(0x00 || entry_bytes)`. Internal nodes are `SHA256(0x01 || left || right)`;
the empty-tree root is `SHA256(b'')`. The all-zero `recent-merkle-root` sentinel for the first message is not an
empty-tree root. This definition applies the CT tree hashing required by `tlog-tiles` to the complete entry.

Every API object containing an `inclusion-proof` **MUST** additionally provide:

| Field | Type | Meaning |
|-------|------|---------|
| `leaf-index` | string | Zero-based leaf index, as an unsigned base-10 integer |
| `tree-size` | string | Number of leaves covered by this proof's `merkle-root`, as an unsigned base-10 integer |
| `entry` | string | Unpadded base64url of the complete 2484-byte entry |

Indices and sizes **MUST** have no leading zeroes except the value `"0"`, and **MUST** be in the range supported by
`tlog-tiles` (at most `2^63 - 1`); a proof requires `0 <= leaf-index < tree-size`. The field `merkle-root` identifies
the tree against which the proof is generated, not an arbitrary current root. Lookup entries **MUST** also include
`record-root`, identifying the tree root immediately after insertion of the referenced enrollment or auxiliary-data
record, so `api/history/view/:hash` can retrieve that record even when its proof covers a later tree.

`api/history` **MUST** include `tree-size` for its advertised root, using the same integer encoding. Earlier 
illustrative API examples omit this common proof metadata; implementations **MUST** include it.

A directory serving a current key or auxiliary-data list **MUST** include top-level `merkle-root` and `tree-size` 
identifying the single accepted prefix from which it derived the entire response, including an empty list. Each 
inclusion proof in that list **MUST** cover this same head. The list contains exactly the active mappings for the
requested Actor after processing that prefix, including moves and revocations. A listed item's `record-root` identifies
the original enrollment even after a move. Its `entry` must match the canonical record at that location, and available
plaintext must match that record's attribute commitments.

An inclusion proof establishes historical membership. A witness cosignature authenticates the log head. Neither attests
that a separate lookup response is complete or that an enrolled key remains active. Independent determination of the 
active set depends on the readable state transitions through that head. A shredded gap that affects those transitions
leaves the result unknown. These limits also apply to empty and 404 responses.

#### Inclusion Proof Verification

The inclusion relation between an entry and a tree head is defined by the following algorithm.

**Inputs**:

* `leaf_hash`: `SHA256(0x00 || entry_bytes)`, as described above, decoded to 32 bytes
* `proof`: Array of intermediate node hashes, each decoded from unpadded base64url to exactly 32 bytes
* `leaf_index`: The index of the leaf in the tree (0-indexed), parsed as an integer
* `tree_size`: Total number of leaves in the tree at the time of the Merkle root, parsed as an integer
* `expected_root`: The 32-byte root decoded after removing the `pkd-mr-v1:` prefix

**Algorithm** (per [RFC 9162 §2.1.3](https://datatracker.ietf.org/doc/html/rfc9162#section-2.1.3)):

```python
def verify_inclusion_proof(leaf_hash, proof, leaf_index, tree_size, expected_root):
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if len(leaf_hash) != 32 or len(expected_root) != 32:
        return False

    node = leaf_hash
    idx = leaf_index
    last = tree_size - 1

    for sibling in proof:
        if last == 0 or len(sibling) != 32:
            return False  # Proof too long or malformed hash

        if idx % 2 == 1 or idx == last:
            # Node is right child or only child at this level
            node = sha256(b'\x01' + sibling + node)
            # Collapse levels skipped by an unbalanced rightmost subtree.
            while idx != 0 and idx % 2 == 0:
                idx = idx // 2
                last = last // 2
        else:
            node = sha256(b'\x01' + node + sibling)

        idx = idx // 2
        last = last // 2

    return node == expected_root and last == 0
```

In this example, `sha256` returns the 32-byte digest, rather than a hash object. The `0x00` leaf prefix and `0x01`
internal-node prefix provide domain separation, preventing second-preimage attacks on the tree structure.

In particular, a three-leaf tree's last leaf has a one-element proof containing the root of the first two leaves;
the verifier **MUST** accept that valid proof without requiring a nonexistent second sibling.

#### Witness Co-Signing

To ensure the integrity and consistency of the Merkle tree across different observers, the system supports witness 
co-signatures. Witnesses are independent entities that monitor the Public Key Directory and co-sign the Merkle tree 
root. This allows clients to verify that the tree they are seeing is the same one that is being observed by the wider
community.

It's not sufficient for Public Key Directory entries to merely validate that a record exists in a Merkle tree. At least
one witness **MUST** also validate that the current state is deterministically reproducible from the history of the
transparency log.

**Minimum Witness Requirements**:

* For basic operation, at least **one** independent witness **MUST** validate the transparency log.
* For production deployments, **three or more** independent witnesses are **RECOMMENDED** to provide meaningful
  protection against witness collusion (see [Witness Collusion](#witness-collusion-attacks)).
* Witnesses **SHOULD** be operated by independent organizations with no shared operational control.
* A 2-of-3 quorum includes an honest signer if at most one witness colludes. Two such quorums can still intersect
  only at the colluding witness. See [Witness Collusion](#witness-collusion-attacks).

To provide a mechanism for this requirement, PKDs are encouraged to send [`Checkpoint`](#checkpoint) Protocol Messages
to their peers.

#### Cosignatures

The system also supports cosignatures, allowing multiple parties to sign the same Merkle tree root. This is useful for
scenarios where multiple entities are responsible for the operation of the Public Key Directory.

##### Cosigning A Merkle Root

A cosignature will be formatted as a JSON string with the following fields:

| Key            | Meaning                                                       |
|----------------|---------------------------------------------------------------|
| `!pkd-context` | Domain separation. Must be set to `fedi-e2ee-v1:cosignature`. |
| `current-time` | [Current timestamp](#timestamps)                              |
| `log-url`      | Canonical HTTPS URL identifying this directory's log.         |
| `tree-size`    | Decimal prefix length, using the inclusion-proof encoding.     |
| `merkle-root`  | Root of the Merkle Tree being validated                       |
| `signature`    | Signature. See below.                                         |

The signature field will be calculated as follows:

```python
def cosign(secret_key, payload):
    payloadToSign = preAuthEncode([
        b'!pkd-context',
        payload['!pkd-context'],
        b'current-time',
        payload['current-time'],
        b'log-url',
        payload['log-url'],
        b'tree-size',
        payload['tree-size'],
        b'merkle-root',
        payload['merkle-root'],
    ])
    payload['signature'] = base64url(crypto_sign(secret_key, payloadToSign))
    return payload
```

That is to say, we pre-auth encode the key, followed by the value, for each of the following payload array indices:
1. `!pkd-context`
2. `current-time`
3. `log-url`
4. `tree-size`
5. `merkle-root`

This encoded value is then signed with ML-DSA-44 (for version 1). The signature is then stored in the payload, and the
whole shebang is JSON-encoded.

##### Verifying a Cosignature

A PKD accepting a submitted witness cosignature **MUST** perform the following checks.

1. Determine which public key to use, based on metadata about who the witness is. 
2. Decode the JSON string into an array or map.
3. Verify all the following keys are set: `!pkd-context`, `current-time`, `log-url`, `tree-size`, `merkle-root`,
   `signature`.
4. Verify that `!pkd-context` matches the required value.
5. Verify that `log-url` equals the canonical URL of this log, `tree-size` is a canonical in-range decimal string,
   and the local root after exactly that many entries equals both `merkle-root` and the root in the request URL.
6. Recreate the `preAuthEncode()` of the provided payload.
7. Verify that the signature is valid for the output of step 6 and the witness' public key.

Register the valid cosignature against that log URL, tree size and root.

### Auxiliary Data Extensions

Auxiliary Data Extensions should be registered in [this GitHub repository](https://github.com/fedi-e2ee/fedi-pkd-extensions).

Each extension should provide a list of input validation steps, which will vary based on the use-case. 

The input validation steps specified by the extension will be performed by the Public Key Directory when parsing an
`AddAuxData` message.

## Cryptography Protocols

This section details any nontrivial cryptographic protocols used in the Public Key Directory server.

Nontrivial is a subjective categorization. For example, signing a message with ML-DSA-44 is considered trivial because a
separate specification exists for ML-DSA-44 (FIPS 204). That is not a criticism of the algorithm.

The authors of this specification strongly recommend asking an applied cryptography expert develop these cryptographic
components.

The cryptography version used for the current specification is [Version 1](#version-1).

### Protocol Message Encryption

When sent over ActivityPub (i.e., generated client-side), the entirety of a Protocol Message **MUST** be encrypted
using [HPKE (RFC 9180)](https://datatracker.ietf.org/doc/rfc9180/).

When a `BurnDown` Protocol Message is issued by an instance server, it **MUST NOT** be HPKE-encrypted.

The encryption process is described in [Encryption of Protocol Messages](#protocol-message-encryption).

The decryption process is described in [Decryption of Protocol Messages](#protocol-message-decryption).

The Public Key Directory chooses the cipher suite used for HPKE from the post-quantum suites supported by both parties.

For the current version of the protocol, clients and servers **MUST** support the
[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), HKDF-SHA256, ChaCha20Poly1305
cipher suite.

See [HPKE cipher suites](#hpke-cipher-suites) for more information.

### Encrypting Message Attributes to Enable Crypto Shredding

The goal of attribute encryption is compliance, not security, but we still consider it important to use a committing
authenticated encryption mode to ensure a backdoor is not possible through an Invisible Salamanders style attack.

We use HKDF to derive two distinct keys for our protocol. One for AES, the other for HMAC-SHA2. We encrypt then MAC
to avoid the [Cryptographic Doom Principle](https://moxie.org/2011/12/13/the-cryptographic-doom-principle.html).

We opt to not use AES-GCM to ensure the ciphertext and authentication tag are key-committing, where GCM does not provide
this security property.

We use a total of 256 bits of randomness. After 2^{85.3} attributes have been encrypted, we expect a key+nonce collision
probability of approximately 2^-85.3. The AES-CTR nonce is derived alongside the encryption key from a 256-bit IKM and
256-bit random value.

Ciphertexts and keys are expected to be [base64url](https://datatracker.ietf.org/doc/html/rfc4648#section-5)-encoded.

We also include a commitment of the plaintext, which is also covered by the ciphertext's authentication tag. This uses
a domain-separated SHA-512 hash to derive the salt for Argon2id.

Each candidate plaintext incurs one Argon2id calculation.

#### Recent Merkle Root Included in Plaintext Commitments

We additionally include the Merkle root of a recent accepted Protocol Message when calculating this commitment. Which 
root is selected **MUST** be stored alongside the ciphertext. By "recent", we strictly mean the following:

Let `N` be the number of accepted entries immediately before admission. For `N > 0`, a candidate must be the root after 
a nonempty prefix of length `S`, where `1 <= S <= N`. Its age is `N - S`. The maximum permitted age is `H = floor(N / 2)`.
The guaranteed window has maximum age `G = min(H, ceil((log2 N)^2))`. Boundaries are inclusive.

* Age 0 through G: the PKD **MUST NOT** reject on age grounds.
* Age greater than G through H: the PKD **MAY** reject on age grounds.
* Age greater than H or a root absent from this log: the PKD **MUST** reject.

At size 1 only the current root qualifies. At size 16, G and H both equal 8, so sizes 8 through 16 qualify and size 7
is stale.

For example, when the PKD is about to insert its 1,000,001st record, the log already has 1,000,000 entries.
The square of log₂(1,000,000) is approximately 397.27, so rounding up gives a guaranteed window of 398.
The root at size 999,602 is exactly 398 entries old and qualifies. A directory experiencing a spike in traffic
may also accept older roots through size 500,000. Size 999,601 is discretionary, and size 499,999 is stale.

For `N = 0` the only valid ordinary `recent-merkle-root` is the 32-zero-byte sentinel
`pkd-mr-v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`. A Checkpoint referencing an empty directory
uses its actual empty-tree root. The sentinel never identifies a tree head.

### Algorithm Suite Versions

Each of the function placeholders in the algorithm descriptions below can refer to these specific constants and
functions.

The `String` type in the tables below are encoded as UTF-8, and should be interpreted as a literal sequence of the bytes
representing these characters.

Note: `len(x)` is defined as the little-endian encoding of the number of octets in the byte string `x`, treated as an
unsigned 64-bit integer. This is congruent to `LE64()` as used in
[PAE from PASETO](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Common.md#pae-definition).

#### Version 1

##### Version 1 Constants

These constants are mostly used for domain separation.

| Constant name   | Type    | Value                                       |
|-----------------|---------|---------------------------------------------|
| VERSION         | Byte    | `0x01`                                      |
| KDF_ENCRYPT_KEY | String  | `"FediE2EE-v1-Compliance-Encryption-Key"`   |
| KDF_AUTH_KEY    | String  | `"FediE2EE-v1-Compliance-Message-Auth-Key"` |
| KDF_COMMIT_SALT | String  | `"FediE2EE-v1-Compliance-KDF-Salt"`         |
| KEY_BITS        | Integer | 256                                         |
| NONCE_BITS      | Integer | 128                                         |

##### Version 1 Functions

| Function Name | Cryptographic Algorithm | Configuration and Miscellaneous Details        |
|---------------|-------------------------|------------------------------------------------|
| Stream        | AES-256-CTR             | To encrypt, XOR the output with the plaintext. |
| Hash          | SHA-512                 |                                                |
| MAC           | HMAC-SHA512             |                                                |
| KDF           | HKDF-HMAC-SHA512        |                                                |
| PwKDF         | Argon2id                | mem = 16MiB, iter = 3, para = 1                |
| Sign          | ML-DSA-44.sign()        |                                                |
| Verify        | ML-DSA-44.verify()      |                                                |

#### Message Attribute Plaintext Commitment Algorithm

**Inputs**:

1. Attribute name (e.g. `actor` from `message`), denoted `a`
2. Plaintext (string, plaintext), denoted `p`
3. The Merkle root of a recent accepted Protocol Message, `m`.
4. Salt, `s`.

**Output**:

1. A compact binary string that represents a commitment of the plaintext.

**Algorithm**:

1. Set `l` to `len(m) || m || len(a) || a || len(p) || p`.
2. Set `Q` to the output of [`PwKDF`](#version-1-functions) with the following parameters:
   * `password` = `l`
   * `salt` = `s`
   * `output length` = `32` (32 bytes, or 256 bits)
3. Output the commitment `Q`.

#### Message Attribute Encryption Algorithm

**Inputs**:

1. Attribute name (e.g. `actor` from `message`), denoted `a`
2. Plaintext (string, plaintext).
3. Input Key Material.
4. The Merkle root of a recent accepted Protocol Message, `m`.

**Output**:

1. A compact binary string that represents an encrypted message attribute value (e.g. the Actor ID in `message.actor`).

**Algorithm**:

1. Set the version prefix `h` to [`VERSION`](#version-1-constants).
2. Generate 32 bytes of random data, `r`.
3. Derive an encryption key, `Ek`, and nonce, `n`, through [`KDF`](#version-1-functions) with a NULL salt and an info 
   string set to `KDF_ENCRYPT_KEY || h || r || len(a) || a`, with an output length of 384 bits. The most significant
   256 bits will be the encryption key, `Ek`, while the remaining 128 bits will be the nonce, `n`.
4. Derive an authentication key, `Ak`, through [`KDF`](#version-1-functions) with a NULL salt and an info string set to
   `KDF_AUTH_KEY || h || r || len(a) || a`, with an output length of 256 bits.
5. Derive a commitment salt, `s`, as the [`Hash`](#version-1-functions) of 
   `KDF_COMMIT_SALT || h || r || len(m) || m || len(a) || a`
   truncated to 128 bits (big endian / the least significant bits).
6. Calculate [a commitment of the plaintext](#message-attribute-plaintext-commitment-algorithm), designated `Q`.
7. Encrypt the plaintext attribute using [`Stream`](#version-1-functions), with the nonce set to `n`, to obtain the
   ciphertext, `c`.
8. Calculate the [`MAC`](#version-1-functions) of `h || r || len(a) || a || len(c) || c || len(Q) || Q`, with `Ak` as 
   the key. Truncate the HMAC output to the rightmost 32 bytes (256 bits) to obtain `t`. This is equivalent to reducing
   the HMAC output modulo 2^{256}.
9. Return `h || r || Q || t || c`.

#### Message Attribute Decryption Algorithm

**Inputs**:

1. Attribute name (e.g. `actor` from `message`), denoted `a`
2. Ciphertext (string, ciphertext).
3. Input Key Material.
4. The Merkle root from `recent-merkle-root` in the message, `m`.

**Output**:

1. Plaintext attribute contents, or decryption failure.

**Algorithm**:

1.  Decompose input 2 into `h`, `r`, `Q`, `t`, and `c`.
    * `h` is always 1 byte long
    * `r` is always 32 bytes long
    * `Q` is always 32 bytes long
    * `t` is always 32 bytes long
    * `c` is always variable (equal to the length of the original plaintext)
2.  Ensure `h` is equal to the expected version prefix ([`VERSION`](#version-1-constants) currently). 
    If it is not, return a decryption error.
3.  Derive an authentication key, `Ak`, through [`KDF`](#version-1-functions) with a NULL salt and an info string set to
    `KDF_AUTH_KEY || h || r || len(a) || a`, with an output length of 256 bits.
4.  Recalculate the [`MAC`](#version-1-functions) of `h || r || len(a) || a || len(c) || c || len(Q) || Q`, with `Ak` 
    as the key. Truncate the HMAC output to the rightmost 32 bytes (256 bits) to obtain `t2`. This is equivalent to 
    reducing the HMAC output modulo 2^{256}.
5.  Compare `t` with `t2`, using a [constant-time compare operation](https://soatok.blog/2020/08/27/soatoks-guide-to-side-channel-attacks/#string-comparison).
    If the two are not equal, return a decryption error.
6.  Derive an encryption key, `Ek`, and nonce, `n`, through [`KDF`](#version-1-functions) with a NULL salt and an info
    string set to `KDF_ENCRYPT_KEY || h || r || len(a) || a`, with an output length of 384 bits. The most significant
    256 bits will be the encryption key, `Ek`, while the remaining 128 bits will be the nonce, `n`.
7.  Decrypt `c` using [`Stream`](#version-1-functions), with the nonce set to `n`, to obtain the message attribute 
    value, `p`.
8.  Derive a commitment salt, `s`, as the [`Hash`](#version-1-functions) of 
    `KDF_COMMIT_SALT || h || r || len(m) || m || len(a) || a`
    truncated to 128 bits (big endian / the least significant bits).
9.  Recalculate [the commitment of the plaintext](#message-attribute-plaintext-commitment-algorithm) to obtain  `Q2`.
10. Compare `Q` with `Q2` using a [constant-time compare operation](https://soatok.blog/2020/08/27/soatoks-guide-to-side-channel-attacks/#string-comparison).
    If the two are not equal, return a decryption error.
11. Return `p`.

### HPKE Cipher Suites

HPKE cipher suites consists of the following information:

* KEM algorithm
* KDF algorithm
* AEAD algorithm

PKD implementations **MUST** use a post-quantum KEM or a post-quantum hybrid KEM for all HPKE operations.
They **MUST NOT** advertise, accept, or fall back to a suite with a classical-only KEM. If the parties have no
supported post-quantum suite in common, the operation fails.

This table includes some example HPKE cipher suites. This list is not exhaustive.

For the mandatory suite, the exact wire identifier is `X-Wing, HKDF-SHA256, ChaCha20Poly1305`, as shown in the
server-public-key response. `MLKEM768-X25519` in the table names the same X-Wing KEM. Implementations **MUST NOT**
interpret it as a different concatenation or combiner. A server advertising another suite **MUST** provide an
unambiguous identifier and the corresponding HPKE KEM, KDF, and AEAD definitions.

| Cipher Suite                                              | Remarks                                         |
|-----------------------------------------------------------|-------------------------------------------------|
| MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305            | Default; must be supported; post-quantum secure |
| MLKEM768-X25519, HKDF-SHA256, AES-256-GCM                 | Post-quantum secure                             |
| ML-KEM-768, HKDF-SHA256, ChaCha20Poly1305                 | Post-quantum secure                             |
| ML-KEM-768, HKDF-SHA256, AES-128-GCM                      | Post-quantum secure                             |

## Client-Side Behavior

From the perspective of the Public Key Directory server, there are two possible "clients" to consider.

1. The **Instance Client:** The Fediverse instance software (Mastodon, etc.).
2. The **End User Client:** Software running on a user's personal device (e.g., Tusky, etc.).

The **Instance Client** is responsible for all access control decisions. The PKD Server is totally agnostic towards
roles, permissions, capabilities, and hierarchies within a given Fediverse instance (which are assumed to be scoped to
specific HTTP hostnames).

It is especially important that [BurnDown](#burndown) protocol messages only be issued by the instance's moderation
team. This is meant to facilitate account recovery (see 
[the relevant security consideration](#revocation-and-account-recovery)). BurnDown messages **MUST NOT** use HPKE 
encryption (the Public Key Directory **MUST** reject a BurnDown if it was HPKE encrypted), but the Instance Client
**MUST** reject plaintext BurnDowns sent by users that do not have elevated privileges. (The [TOTP](#totp) feature is
meant as defense-in-depth.)

### End User Clients

The End User Client software is responsible for managing a user's secret keys and issuing encrypted protocol messages,
such that the Instance Client cannot selectively censor certain types of protocol messages.

With the sole exception of [RevokeKeyThirdParty](#revokekeythirdparty), End User-generated Protocol Messages intended 
for the Public Key Directory **MUST** be sent to the Instance Client first. The Instance Client will handle access 
control logic and then forward the Protocol Message to the Public Key Directory (with the necessary HTTP Message 
Signature, as specified in [IETF RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)).

To prevent a malicious instance admin from selectively censoring different protocol message types, every protocol 
message emitted by the End User client **SHOULD** encrypt the protocol messages with [HPKE](#hpke-cipher-suites).

End User Clients, therefore, are only required to implement the 
[HPKE encrypted protocol message format](#hpke-encrypted-protocol-message-format).

### Instance Clients

Instance Clients are the component installed on the Instance software (e.g., Mastodon) that talks directly to the
Public Key Directory server-side software. These clients **MAY** also be used by Public Key Directory servers to talk
to each other (i.e., [Checkpoint](#checkpoint) messages).

The primary use case for Instance Clients is pass HPKE-encrypted messages from the End User Client to the Public Key
Directory on behalf of the Actor, with the necessary HTTP Message Signature.

For [non-Fireproof](#fireproof) Actors enrolled on the instance, administrators **MAY** also issue [BurnDown](#burndown)
messages to help their users re-enroll fresh keys to the Public Key Directory. These BurnDown messages will be generated
by the Instance software directly (with a [one-time password](#totp), if a TOTP secret was previously enrolled) and
**MUST NOT** be HPKE-encrypted.

Instance Clients, therefore, are only required to implement the
[plaintext protocol message format](#plaintext-protocol-message-format), as well as the ActivityStream wrapping
(since the Instance software speaks ActivityPub, while client software is not required to).

### Wire Format for Protocol Messages

For delivery via ActivityPub, the Protocol Message wrapper is serialized as a JSON string and passed to the Inbox
as a Direct Message.

These formatted JSON strings will be embedded as the `content` field in an ActivityStream `object`.

Consider the following ActivityStream JSON message.

```json5
{
  "@context": "https://www.w3.org/ns/activitystreams",
  "id": "https://your-domain.com/activities/uuid-goes-here",
  "type": "Create",
  "actor": "https://your-domain.com/users/sender-username",
  "to": [
    "https://public-key-directory/users/pubkeydir" /* (whatever /api/info says is the actor) */
  ],
  "object": {
    "id": "https://your-domain.com/objects/uuid-goes-here",
    "type": "Note",
    "attributedTo": "https://your-domain.com/users/sender-username",
    "to": [
      "https://public-key-directory/users/pubkeydir"
    ],
    "content": "JSON BLOB GOES HERE", // <-- JSON blob goes here!
  }
}
```

The `JSON BLOB GOES HERE` placeholder will contain a JSON string containing the protocol message contents, as defined by
the following subsections.

#### HPKE-encrypted Protocol Message Format

HPKE-encrypted Protocol Messages will be formatted as follows:

```json5
{
  /* Static context for all HPKE-encrypted messages: */
  "!pkd-context": "fedi-e2ee:v1-encrypted-message",
  /* Actor ID that issued the request (used for validating HTTP signatures): */
  "actor": "https://example/user/alice",
  "hpke-key-id": "base64url-server-key-identifier",
  "hpke-ciphersuite": "X-Wing, HKDF-SHA256, ChaCha20Poly1305",
  /* HPKE enc || ct with "hpke:" prefix: */
  "encrypted-message": "hpke:base64urlgoeshere"
}
```

See [Protocol Message Encryption](#protocol-message-encryption).

#### Plaintext Protocol Message Format

Plaintext messages will be formatted as follows:

```json5
{
  /* Static context for all plaintext messages: */
  "!pkd-context": "fedi-e2ee:v1-plaintext-message",
  /* Actor ID that issued the request (used for validating HTTP signatures): */
  "actor": "https://example/user/bob",
  /* Plaintext JSON-encrypted message as a string: */
  "message": "{\"!pkd-context\":\"...\",\"action\":\"...\",/*...*/}",
}
```

## Security Considerations

### Rules For Cryptography Implementors

All implementations of cryptographic primitives (i.e., AES) must be resistant to side-channel attacks and use the
strictest possible validation criteria.

#### Entropy and Randomness

For randomness and entropy, the Operating System's Cryptographic Pseudo-Random Number Generator (CSPRNG) **MUST** be 
used. All cryptographic random values (nonces, keys, salts, IKM) **MUST** be generated using:

* **Linux (kernel 4.17 and newer)**: `getrandom(buf, len, 0)` syscall or `/dev/urandom` device
* **macOS/BSD**: `arc4random_buf(buf, len)` or `getentropy(buf, len)`
* **Windows**: `BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, buf, len, 0)` or `RtlGenRandom(buf, len)`
* **JavaScript (browser)**: `crypto.getRandomValues(buf)`
* **JavaScript (Node.js)**: `crypto.randomBytes(len)` or `crypto.getRandomValues(buf)`

Implementations **MUST NOT** use:

* `Math.random()` or similar non-cryptographic PRNGs
* Unseeded or predictably-seeded PRNGs (e.g., `srand(time(NULL))`)
* Custom RNG implementations without expert cryptographic review
* Userspace libraries that may have weak entropy (e.g., OpenSSL's `RAND_bytes()`, which is not fork-safe)

**Entropy Requirements**: Input Key Material (IKM) generation **MUST** use at least 256 bits of entropy from the OS 
CSPRNG. Nonces and salts **SHOULD** use at least 128 bits of entropy.

**Error Handling**: If the CSRNG fails or is unavailable (e.g., on early boot with insufficient entropy), 
implementations **MUST** abort the cryptographic operation and return an error. Implementations **MUST NOT** fall back
to weak or predictable random number generation.

#### Cryptographic Algorithms

For AES, this means only supporting hardware acceleration or constant-time, bitsliced software implementations.

For Ed25519 (used in RFC 9421 HTTP signatures), this means rejecting low-order public keys or non-canonical signatures.

For ML-DSA-44, this means using a constant-time implementation that performs all validity checks specified in FIPS 204.

For Argon2id, this means that at least one of the rounds must use data-independent memory addresses. It's acceptable if
one or more rounds uses data-dependent memory addresses to improve GPU attack resistance.

#### Encoding Codecs

When base64url-encoding a non-secret value, there is no expectation of constant-time behavior. However, if the data
being encoded or decoded is a secret (e.g., plaintext or cryptography key), the codec **MUST** be implemented in
constant-time.

> An example of constant-time base64url encoding is available in [PHP](https://github.com/paragonie/constant_time_encoding/blob/master/src/Base64UrlSafe.php).
> The linked class extends the behavior of [this class](https://github.com/paragonie/constant_time_encoding/blob/master/src/Base64.php),
> but it should be easy to see how the pieces fit together.

#### Miscellaneous

When comparing cryptographic outputs, a constant-time comparison **MUST** always be used.

### Cryptographic Agility

This specification uses sequential versioning as a mechanism for cryptographic agility with minimal in-band signaling.
Each suite of algorithm is assigned to a number, which provides a hard-coded set of cryptographic primitives. 

There are no options within each version; only one algorithm is permitted in a specific context. Should multiple use
cases exist that demand different algorithms, each use case will be codified in a distinct version.

The suite of algorithms used are outlined in the [Algorithm Suite Versions](#algorithm-suite-versions) section.

### Interoperability As A Non-Goal

Other software and protocols are welcome to be compatible with our designs, but we will make no effort to support
incumbent designs or protocols (i.e., the PGP ecosystem and its Web Of Trust model).

### Encryption of Protocol Message Attributes

Erasing an attribute key removes a means of decryption. The public commitment remains a test for candidate plaintexts, 
including low-entropy or already known Actor IDs. Each guess incurs the Argon2id cost for that record. Key erasure 
cannot make a previously disclosed or readily guessed value unknowable.

This allows operators to store these fields and honor such requests without having to violate the integrity of the
underlying transparency log when a legal request comes in.

#### Plaintext Commitment

When the Public Key Directory has the symmetric key, it will respond to queries with both the ciphertext and the
corresponding plaintext. In order to keep the PKD honest, the ciphertext includes a commitment to the plaintext. It
should be computationally infeasible for a PKD to convincingly lie about the plaintext that produced a given ciphertext,
even though the key is not being disclosed.

To accomplish this, the commitment is a Argon2id KDF output where the password is based on the plaintext value, 
attribute name, and a recent Merkle root for a previously accepted Protocol Message.

The salt is calculated from the random value used for encrypting this record, the attribute name, and the same recent
Merkle root as the password.

The goal of this construction is to be completely deterministic based on public inputs (plaintext, attribute name, 
recent Merkle root), yet still difficult to perform offline dictionary attacks against (i.e., rainbow tables).

The resulting plaintext commitment consists of a 256-bit Argon2id KDF output. This commitment is also covered by the
authentication tag on the associated ciphertext, which is then committed to a new Merkle root. This gives no opportunity
for the server to behave dishonestly about which plaintext corresponds to a committed ciphertext, outside complying with 
Right To Be Forgotten style legal demands.

### Revocation and Account Recovery

Public key revocation is a thorny topic, and is difficult to balance for all threat models.

Some users may want the ability to re-establish themselves in the protocol, no matter how badly they mismanage their 
keys. Thus, their instance being able to issue a [`BurnDown`](#burndown) is essential as a break-glass feature for 
account recovery.

Other users may expect a higher degree of security, and may wish to opt out of this `BurnDown` capability from their
Fediverse instance. Once they have opted out, the only way to undo opting out is by issuing an `UndoFireproof`.

[`RevokeKeyThirdParty`](#revokekeythirdparty) is an emergency feature that allows anyone to pull the plug on a 
compromised identity key. Every time one is issued, the community should pay close attention to the Actor affected by 
it.

The PKD **MUST** honor a valid token even when it revokes a Fireproof Actor's only active key. The Actor retains
Fireproof status.

### Minimal Trust of Instance Operators

A malicious operator of your Fediverse server can do the following:

1. Issue an `AddKey` protocol message for any Actor on that instance that is eligible for self-signed enrollment and has no active keys.
2. Issue a `BurnDown` protocol message for any Actor on that instance that is not currently Fireproof, if the PKD supports `BurnDown`.

The first capability is necessary in order to bootstrap trust on first use. These messages must be signed by your
server to ensure that the first public key you register has come from your Fediverse server. However, a malicious admin
can issue `AddKey` messages for users that have not currently enrolled.

The second capability is an emergency break-glass feature to allow a user that has lost all their secret keys to regain
access to their account. The instance operator can publish a `BurnDown` to "reset" the PKD for a given Actor, which
distrusts all of that Actor's public keys and allows them to start over with a fresh `AddKey` to enroll from zero.

A malicious instance operator could use this to replace a user's public key with one the operator can sign messages for.
Therefore, we strongly recommend that independent third parties scrutinize any use of `BurnDown`.

If users wish to opt out of being able to ever issue a `BurnDown`, they can issue a `Fireproof` at any time to turn this
feature off. The only way to reverse this opt-out is to issue an `UndoFireproof` message, signed by one of the user's
secret keys. This is a deliberate design decision to enable power users to choose security over convenience, without
being forever locked out of convenience if their personal threat model changes.

Each Public Key Directory instance may choose whether to receive `BurnDown` messages.

#### Position Statement From the Authors

Any attempt to enable account recovery is necessarily a backdoor, no matter how it's designed or implemented. This is
tautology: granting access when you have no credentials to gain access is a violation of the integrity (and, sometimes,
the confidentiality) of a system.

Conversely, [security at the cost of usability comes at the cost of security](https://security.stackexchange.com/a/6116).
We introduced this capability in our designs in order to improve the usability of protocols that build upon our Public
Key Directory project. We include an explicit, reversible opt-out mechanism for any users that might feel threatened
by the existence of this capability.

We believe this strikes the right balance between security and usability. It's important that this is communicated
transparently to users, and they are made aware of the `Fireproof` opt-out mechanism (and its consequences).

Security researchers and whistleblowers **SHOULD** keep up-to-date on any use of `BurnDown` in their social graph, as
well as any suspicious `AddKey` messages for users that have no interest in end-to-end encryption. Both signals may
serve as clues that someone may be up to no good, but they could also indicate a harmless human error. Don't jump to
conclusions based on these issuances alone.

Finally, the entire point of using Transparency Logs is to force attackers to publish their activity, which enables
defenders and activists to be immediately aware of the potentially malicious actions. You cannot attack the network
to impersonate a flammable Actor without risking detection.

### Availability

Client software **SHOULD** route Protocol Messages to more than one Public Key Directory, in case of catastrophic
outages or data corruption, as outlined in [the threat model](#cosmic-ray-causes-a-bit-flip-on-stored-data-or-the-result-of-a-computation).

Each Public Key Directory **SHOULD** use a different symmetric key for attribute encryption. Fediverse Servers **MAY** 
accept batches of different Protocol Messages (one for each Public Key Directory), and then fan them out asynchronously.
Clients **SHOULD** also use a [recent Merkle root](#recent-merkle-root-included-in-plaintext-commitments) from the 
Transparency Log instance tied to that particular Public Key Directory.

When requesting the public keys or auxiliary data for a specific ActivityPub actor, clients **SHOULD** query multiple
Public Key Directories. The **RECOMMENDED** behavior is to require a specific entry exists in multiple PKDs to meet some
client-side-configurable Quorum, and reject public keys that have not yet been broadcast to, and accepted by, sufficient
Public Key Directory servers.

### Reasoning for Encryption of Protocol Messages from Clients

If clients seek to hide the contents of any Protocol Message they are sending to the Public Key Directory from the 
Fediverse Server that hosts their account, this provides a mechanism to prevent an honest but curious admin from 
comprehending their actions.

The public key **MUST** be fetched directly from each Public Key Directory. Client software **MUST NOT** trust any
public key provided by the Fediverse Server.

All client-originated protocol messags **MUST** use HPKE encryption. The only messages that are not in scope for this
HPKE requirement are:

1. [RevokeKeyThirdParty](#revokekeythirdparty), since it can also bypass the instance entirely.
2. [BurnDown](#burndown), since it is not transmitted via ActivityPub.
3. [Checkpoint](#checkpoint), since it is not generated client-side.

### Quantifying the Trustworthiness of the Public Key Directory

Public keys distributed through the Public Key Directory can be generally considered more trustworthy than *Trust On 
First Use* (TOFU) but less trustworthy than manually-verified public keys communicated out-of-band.

The exact point on the continuum between these extremes is indeterminate and may depend on various individuals'
risk appetites. When building applications atop this protocol, keep this in mind.

This system has no concept of Authorities in its design. Trust decisions must be made at the edge, and cannot be 
totally outsourced to the Public Key Directory (at least, without relying on hypothetical third-party designs).

Don't blindly assume that the public keys we vend are trusted to the maximum level without the users verifying some
other mechanism (e.g. safety numbers).

### Understanding the role of signatures at different layers of the protocol

There are signatures at multiple layers of the protocol. Each signature has a different purpose and provides different
security properties.

The outermost layer (ActivityPub, HTTP Message Signatures via RFC 9421) exists solely to authenticate a Protocol Message
between a Fediverse instance and the Public Key Directory server. This asserts that the Protocol Message being passed to
the Directory has come from an authenticated user to the instance. This signature is not stored or committed to the 
Transparency Log.

Consequently, the current log format does not let a later witness independently validate instance authorization of
an initial enrollment, migration destination, or BurnDown. The PKD's entry signature attests that the PKD accepted
the request; it does not prove that the instance supplied a valid HTTP signature. Witness state replay necessarily
trusts that acceptance decision for these operations. A malicious PKD can fabricate such an acceptance without
leaving independently verifiable instance authorization in the log. Checkpoints and cosignatures do not restore
discarded evidence. Removing this trust assumption requires a separately specified, logged authorization-evidence
format, including historical signing-key validation. TOTP management is off-log and BurnDown records omit the OTP.
Replay must also trust the PKD's contemporaneous TOTP check.

In the middle layer, you have the Protocol Message Signatures. These are generated client-side by the end users. The
signed bundles are then HPKE-encrypted to the Directory's encapsulation key. This ciphertext is then passed to the 
Instance. If the user has permission to send messages to the Directory, the Instance will pass it on with a valid HTTP
Message Signature attached to the blob.

Instances **SHOULD** reject plaintext messages from being signed and passed onto the server and provide a specific 
mechanism for moderators to use for account recovery (which will use the [BurnDown API](#post-apiburndown).

At the bottom layer, each leaf on the Merkle Tree consists of [three components](#tlog-integration), including a
signature (generated by the Directory) of the Protocol Message. This allows third parties to ensure each leaf on the
tree was signed by the Public Key Directory server. It also introduces a bit of unpredictability to the Merkle Root for
each message (provided the server's secret key is kept secret).
