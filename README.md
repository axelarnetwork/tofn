# tofn: a cryptography library in Rust

Tofn provides the following:

* An implementation of ECDSA SECP256k1 signing scheme.
* An implementation of ED25519 signing scheme.
* An implementation of the ML-DSA-65 signing scheme ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).
* An implementation of the SLH-DSA-SHA2-128-16-AXL signing scheme ([FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) SLH-DSA with a custom limited-signature parameter set in the style of the [NIST SP 800-230](https://doi.org/10.6028/NIST.SP.800-230.ipd) draft: n=16, h=22, d=1, a=14, k=9, w=4), limited to 2^16 signatures per key.

tofn is primarily used as part of [tofnd](https://github.com/axelarnetwork/tofnd) for the [Axelar network](https://www.axelar.network). For an older version of the library that included a threshold ECDSA implementation, see the section below on Threshold cryptography.

## Setup

* Get the latest version of Rust stable.
* Have a C compiler (such as `gcc` or `clang`): the `mldsa65` feature builds [AWS-LC](https://github.com/aws/aws-lc) through `aws-lc-rs`.
* Clone this repo.
* Run `cargo build` to build the library.
* Run `cargo test` to run the tests.
* Run `GOLDIE_UPDATE=1 cargo test` to generate golden files for relevant tests.

## Threshold cryptography

For an implementation of the [GG20](https://eprint.iacr.org/2020/540.pdf) threshold-ECDSA protocol,
see this version of [tofn](https://github.com/axelarnetwork/tofn/tree/0b441ed758ebed6726f7a2cf1ccce6a95c33152c). This GG20 protocol implementation should not be considered ready for production since it has *known vulnerabilities* against [recently discovered attacks](https://www.verichains.io/tsshock/) on the protocol implementation. This was removed from `tofn` as it is not being used in the Axelar protocol.

## License

All crates licensed under either of

* [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
* [MIT license](http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
