"""Verify pilot HTTP resource and request validation boundaries."""

from email.message import Message
from io import BytesIO
import socket
import unittest
from unittest.mock import Mock, patch

from defense.pilot_http import PilotHTTPServer
from scripts.run_pilot_review_queue import handler_for


class PilotHTTPTests(unittest.TestCase):
    def test_server_starts_total_deadline_and_cancels_it_when_finished(self):
        server = object.__new__(PilotHTTPServer)
        connection = Mock()
        client_address = ("127.0.0.1", 1234)
        with (patch("defense.pilot_http.Timer") as timer,
              patch("http.server.HTTPServer.process_request") as handle):
            server.process_request(connection, client_address)
        duration, close = timer.call_args.args
        self.assertEqual(duration, 10)
        timer.return_value.start.assert_called_once_with()
        handle.assert_called_once_with(connection, client_address)
        timer.return_value.cancel.assert_called_once_with()
        close()
        connection.shutdown.assert_called_once_with(socket.SHUT_RDWR)

    def test_reviewer_rejects_incomplete_request_and_duplicate_media_type(self):
        queue = Mock()
        for incomplete in (True, False):
            with self.subTest(incomplete=incomplete):
                handler = object.__new__(handler_for(queue))
                handler.path = "/reviews/" + "a" * 64 + "/assignment"
                handler.headers = Message()
                handler.headers["Authorization"] = "Bearer fixture"
                handler.headers["Content-Type"] = "application/json"
                data = b'{"owner":"analyst","expected_revision":1}'
                handler.headers["Content-Length"] = str(len(data) + incomplete)
                if not incomplete:
                    handler.headers["Content-Type"] = "application/json"
                handler.rfile, handler._response = BytesIO(data), Mock()
                handler.do_POST()
                expected = "invalid_review_body_length" if incomplete else "invalid_review_content_type"
                handler._response.assert_called_once_with(400, {"error": expected})
        queue.assign.assert_not_called()
