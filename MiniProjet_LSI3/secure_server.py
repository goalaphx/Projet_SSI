
import http.server, ssl, threading, os

# Generate Cert
if not os.path.exists("/tmp/mininet_sec_project/server.pem"):
    os.system("openssl req -new -x509 -keyout /tmp/mininet_sec_project/server.pem -out /tmp/mininet_sec_project/server.pem -days 365 -nodes -subj '/CN=10.0.1.100' 2>/dev/null")

def run_https():
    server_address = ('0.0.0.0', 443)
    httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="/tmp/mininet_sec_project/server.pem", keyfile="/tmp/mininet_sec_project/server.pem")
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

def run_http_redirect():
    class RedirectHandler(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            self.send_response(301)
            self.send_header('Location', 'https://10.0.1.100' + self.path)
            self.end_headers()
    http.server.HTTPServer(('0.0.0.0', 80), RedirectHandler).serve_forever()

threading.Thread(target=run_http_redirect, daemon=True).start()
run_https()
