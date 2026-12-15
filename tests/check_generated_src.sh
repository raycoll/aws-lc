#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

set -exo pipefail

function decompress_generated_src() {
  pushd "$1"
  tar jxvf crypto_test_data.cc.tar.bz2
  rm -f crypto_test_data.cc.tar.bz2
  popd
}

# Take current contents of generated-src and move to another directory
mv ./generated-src ./generated-src-bak

# Regenerate contents of generated-src
python3 ./util/generate_build_files.py

# Identical archives have identical contents. Allow different compression
# or tar metadata by comparing the extracted files when the archives differ.
if ! cmp -s ./generated-src/crypto_test_data.cc.tar.bz2 ./generated-src-bak/crypto_test_data.cc.tar.bz2; then
  decompress_generated_src ./generated-src-bak
  decompress_generated_src ./generated-src
fi

if [[ $(diff -qr ./generated-src ./generated-src-bak) ]]; then 
    echo "Contents of generated-src are not up-to-date."
    exit 1;
fi

echo "Contents of generated-src are up-to-date."
