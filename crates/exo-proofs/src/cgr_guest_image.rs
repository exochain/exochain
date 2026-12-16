// Copyright 2026 Exochain Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! Reviewed candidate image id of the CGR combinator-reduction zkVM guest.
//!
//! This is the trusted guest image id the CGR verification boundary derives
//! its expected [`crate::envelope::ProofEnvelope`] from. It is reviewed
//! candidate data, not a value computed at build time: the fixture generator
//! (`crates/exo-cgr-prover`, `generate-cgr-receipt-fixture`) builds the guest
//! with `RISC0_BUILD_GUEST=1`, derives the image id from the built ELF,
//! publishes it to `crates/exo-cgr-prover/fixtures/cgr_guest_image_id.hex`
//! and the fixture manifest, and refuses to prove when this constant differs.
//! Keeping the value here lets the node and the lightweight
//! `exo-cgr-methods` build use the same 32 bytes without the RISC Zero
//! proving toolchain.

/// Guest image id as the eight `u32` words RISC Zero reports
/// (`risc0_zkvm::Digest` words, as emitted by `risc0-build`).
pub const CGR_GUEST_IMAGE_ID_WORDS: [u32; 8] = [
    1454171545, 2144034107, 1945426161, 2456589793, 2924948385, 1553091193, 2995150438, 3989333829,
];

/// Guest image id as 32 bytes: each word little-endian, in word order. This
/// is the existing encoding used by `exo_cgr_methods::guest_image_id_bytes`
/// and by `risc0_zkvm::Digest::as_bytes`.
pub const CGR_GUEST_IMAGE_ID: [u8; 32] = image_id_words_to_le_bytes(CGR_GUEST_IMAGE_ID_WORDS);

/// Encode RISC Zero image-id words as 32 bytes, little-endian per word.
#[must_use]
pub const fn image_id_words_to_le_bytes(words: [u32; 8]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut index = 0;
    while index < 8 {
        let word = words[index].to_le_bytes();
        bytes[index * 4] = word[0];
        bytes[index * 4 + 1] = word[1];
        bytes[index * 4 + 2] = word[2];
        bytes[index * 4 + 3] = word[3];
        index += 1;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::{CGR_GUEST_IMAGE_ID, CGR_GUEST_IMAGE_ID_WORDS, image_id_words_to_le_bytes};

    #[test]
    fn image_id_bytes_use_little_endian_word_encoding() {
        let words = [
            0x0403_0201,
            0x0807_0605,
            0x0c0b_0a09,
            0x100f_0e0d,
            0x1413_1211,
            0x1817_1615,
            0x1c1b_1a19,
            0x201f_1e1d,
        ];
        let expected: Vec<u8> = (1u8..=32).collect();
        assert_eq!(image_id_words_to_le_bytes(words).to_vec(), expected);
    }

    #[test]
    fn reviewed_image_id_bytes_match_reviewed_words() {
        let mut expected = Vec::with_capacity(32);
        for word in CGR_GUEST_IMAGE_ID_WORDS {
            expected.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(CGR_GUEST_IMAGE_ID.to_vec(), expected);
        assert_ne!(
            CGR_GUEST_IMAGE_ID, [0u8; 32],
            "the reviewed CGR guest image id must be set from a built guest ELF"
        );
    }
}
