"""Bound socket lifetime for the private pilot HTTP services."""

from http.server import HTTPServer
import socket
from threading import Timer


class PilotHTTPServer(HTTPServer):
    """Add a total deadline to the handlers' inactivity timeouts."""

    request_deadline_seconds = 10

    def process_request(self, request, client_address):
        def close_expired_connection():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                # The handler or the peer may already have closed the connection.
                pass

        watchdog = Timer(self.request_deadline_seconds, close_expired_connection)
        watchdog.daemon = True
        watchdog.start()
        try:
            super().process_request(request, client_address)
        except (ConnectionError, TimeoutError):
            self.shutdown_request(request)
        finally:
            watchdog.cancel()
