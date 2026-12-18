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

"""Synthetic model endpoint for local middleware checks; no authentication."""

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Fixture(BaseHTTPRequestHandler):
    records: list[dict] = []
    lock = threading.Lock()

    def respond(self, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/requests":
            self.send_error(404)
            return
        with self.lock:
            body = json.dumps(self.records).encode()
        self.respond(body)

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 262144:
                self.send_error(413)
                return
            body = self.rfile.read(size).decode("utf-8")
            request = json.loads(body)
            if not isinstance(request, dict):
                raise ValueError("Expected an object")
        except (UnicodeDecodeError, ValueError):
            self.send_error(400)
            return
        with self.lock:
            self.records.append({"json": request, "body": body})
        streaming = bool(request.get("stream"))
        response = {
            "id": "fixture-completion",
            "object": "chat.completion.chunk" if streaming else "chat.completion",
            "created": int(time.time()),
            "model": request.get("model", "example"),
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "stop",
                    "delta" if streaming else "message": {"role": "assistant", "content": "Fixture response."},
                }
            ],
        }
        data = json.dumps(response)
        self.respond(
            f"data: {data}\n\ndata: [DONE]\n\n".encode() if streaming else data.encode(),
            "text/event-stream" if streaming else "application/json",
        )

    def log_message(self, format: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18081)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.bind, args.port), Fixture) as server:
        print(f"Local fixture listening on http://{args.bind}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
