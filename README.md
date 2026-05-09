# DealRoom

Local-first sales engagement scaffold for enterprise deal management.

## Run locally

```bash
pip install -r requirements.txt
python -m dealroom
```

The app listens on `http://0.0.0.0:3000`.

## Demo credentials

- `admin` / `admin123`
- `manager` / `manager123`
- `ae` / `ae123`

## Tests

```bash
python -m unittest discover -s tests
```

## Data

The app uses a SQLite file at `data/dealroom.sqlite3` and seeds demo records on first start.

