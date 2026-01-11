import http.server, ssl

server_address = ('0.0.0.0', 443)
httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)

# Modern SSL Context
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile="server.pem", keyfile="server.pem")

httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

print("Secure HTTPS Server running on port 443...")
httpd.serve_forever()
