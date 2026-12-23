import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

URL = "http://127.0.0.1:5001/login"
GUESSES = ["password", "12345678", "qwertyui", "letmein123", "alice1234", "iloveyou1", "AlicePass123"]

for number, guess in enumerate(GUESSES, start=1):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
    page = opener.open(URL).read().decode()
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    data = urllib.parse.urlencode({"username": "alice", "password": guess, "csrf_token": token}).encode()
    try:
        response = opener.open(URL, data)
        status = response.status
        found = response.url.endswith("/bookings")
    except urllib.error.HTTPError as error:
        status = error.code
        found = False
    print(number, guess, status)
    if found:
        print("PASSWORD FOUND:", guess)
        break
    if status == 429:
        print("BLOCKED by rate limit")
        break
