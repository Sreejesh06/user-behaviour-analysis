# User Behavior Analytics (Adaptive Auth Demo)

This project showcases an adaptive authentication workflow with risk scoring, MFA, and anomaly detection backed by MongoDB. It is packaged as a Flask application and can be deployed locally with Docker for quick evaluation.

## Quick Start (Docker)

Prerequisites:

- Docker Desktop 4.24+ or Docker Engine 24+
- Docker Compose v2 (bundled with recent Docker Desktop releases)

Steps:

1. Clone the repository:
   ```bash
   git clone https://github.com/Sreejesh06/user-behaviour-analysis.git
   cd user-behaviour-analysis
   ```
2. Launch the stack (Flask app + MongoDB):
   ```bash
   docker compose up --build
   ```
3. Visit the dashboard at http://localhost:5000.

The compose file exposes MongoDB on port 27017 if you want to inspect the database with MongoDB Compass. A named volume keeps the Mongo data between runs.

### Seeding Demo Data

Use the running application container to populate sample users and login events:

```bash
docker compose exec app python scripts/seed_demo_data.py
```

## Configuration

The default Docker compose file sets sensible demo values. Override them by creating a `.env` file in the project root before running `docker compose`:

```env
SECRET_KEY=your-strong-secret
MONGO_URI=mongodb://mongo:27017
MONGO_DB_NAME=user_behavior_analytics
SMTP_HOST=
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM_EMAIL=
```

Additional optional settings are documented in `.env.example`.

To use an external MongoDB instance, adjust `MONGO_URI` (and credentials if required) and remove the `mongo` service from `docker-compose.yml`.

## Local Development (without Docker)

1. Create a virtual environment and install dependencies:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Export environment variables (or copy `.env.example` to `.env`).
3. Run the development server:
   ```bash
   flask --app app.py --debug run
   ```

## Project Structure

```
app/                Flask application package
scripts/            Utility scripts (seed demo data)
docker-compose.yml  Docker stack definition (app + MongoDB)
Dockerfile          Application image definition
```

## License

Released under the MIT License.
