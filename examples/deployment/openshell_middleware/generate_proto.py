# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Generate example-local bindings from a verified OpenShell checkout."""

import argparse
import re
import subprocess
import sys
from pathlib import Path

OPENSHELL_REVISION = "dff5c7f7a4204177803e47ae3af75353709905c9"
PROTO_FILES = ("proto/extension.proto", "proto/supervisor_middleware.proto")


def generate(source: Path) -> Path:
    source = source.resolve()
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if revision != OPENSHELL_REVISION:
        raise ValueError(f"OpenShell must be checked out at {OPENSHELL_REVISION}; got {revision}")
    dirty = subprocess.check_output(
        ["git", "-C", str(source), "status", "--porcelain", "--", *PROTO_FILES], text=True
    ).strip()
    if dirty:
        raise ValueError("OpenShell protocol files must match the pinned revision")

    output = Path(__file__).resolve().parent / "_proto"
    output.mkdir(exist_ok=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "grpc_tools.protoc",
            f"-I{source / 'proto'}",
            f"--python_out={output}",
            f"--grpc_python_out={output}",
            *(str(source / name) for name in PROTO_FILES),
        ],
        check=True,
    )
    for generated in output.glob("*.py"):
        content = re.sub(
            r"^import ((?:extension|supervisor_middleware)_pb2) as ",
            r"from . import \1 as ",
            generated.read_text(),
            flags=re.MULTILINE,
        )
        generated.write_text(content)
    (output / "__init__.py").touch()
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openshell-source", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = generate(args.openshell_source)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        parser.exit(1, f"Cannot generate middleware bindings: {error}\n")
    print(f"Generated bindings in {output}")


if __name__ == "__main__":
    main()
