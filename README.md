# Gallery Visit Booking

A small Flask app for the Secure Software Development module. It runs on http://127.0.0.1:5001.

## Quick start
1. `pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and fill in `SECRET_KEY` and `PORTAL_DATA_KEY`
3. `python init_db.py`
4. `python app.py`
5. `pytest -q`

## Demo accounts (local lab only)
| User | Password | Role |
|---|---|---|
| alice | AlicePass123 | visitor |
| bob | BobPass1234 | visitor |
| sara | SaraStaff123 | staff |

## Switches in .env (`on` or `off`, restart the app after a change)
`CSRF_PROTECTION`, `SECURITY_HEADERS`, `RATE_LIMIT`

## Attack demos (only against your own copy)
`python -m http.server 8000 --bind 127.0.0.1 --directory attacks`
Part 2 (Secure DevOps): this project uses Git, GitHub Actions, Docker and Kubernetes.
