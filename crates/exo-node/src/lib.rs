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

//! Reusable, non-routed EXOCHAIN node runtime adapters.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod crosschecked_anchor_http;
pub mod crosschecked_anchor_store;

// The mechanics tests address this crate by the name its callers use.
#[cfg(test)]
extern crate self as exo_node;

#[cfg(test)]
#[path = "../tests/support/crosschecked_anchor_governance.rs"]
mod crosschecked_anchor_governance_support;
// Existing HTTP and persistence mechanics tests, kept under test-only code:
// the shipped registry handle no longer writes, so these tests open the
// test-only mechanics handle.
#[cfg(test)]
mod crosschecked_anchor_http_mechanics_tests;
#[cfg(test)]
mod crosschecked_anchor_store_mechanics_tests;
