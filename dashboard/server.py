# dashboard/server.py
import http.server
import socketserver
import os
import webbrowser

class CORSHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        super().end_headers()
    
    def log_message(self, format, *args):
        # Suppress default logging
        pass

def start_dashboard():
    # Change to the dashboard directory
    dashboard_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(dashboard_dir)
    
    PORT = 8000
    
    try:
        with socketserver.TCPServer(("", PORT), CORSHTTPRequestHandler) as httpd:
            print(f"🚀 OSINT Dashboard Server")
            print(f"📊 Serving at: http://localhost:{PORT}")
            print(f"📁 Dashboard directory: {dashboard_dir}")
            print("\n🔍 Loading data from:")
            print("   - CISA KEV")
            print("   - GreyNoise") 
            print("   - MITRE ATT&CK")
            print("   - Shodan")
            print("   - Spamhaus")
            print("   - VirusTotal")
            print("   - AlienVault OTX")
            print("   - AbuseIPDB")
            print("\n⏹️  Press Ctrl+C to stop the server")
            
            # Open browser automatically
            webbrowser.open(f'http://localhost:{PORT}')
            
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                print("\n🛑 Server stopped by user")
                
    except OSError as e:
        if "Address already in use" in str(e):
            print(f"❌ Port {PORT} is already in use!")
            print("💡 Try: kill -9 $(lsof -ti:8000)  # On Linux/Mac")
            print("💡 Or use: netstat -ano | findstr :8000  # On Windows")
        else:
            print(f"❌ Server error: {e}")

if __name__ == "__main__":
    start_dashboard()