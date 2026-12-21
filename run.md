# Run NETRAXIS

**SEE BEYOND THE NETWORK.** — *Detect. Analyze. Investigate.*  
Advanced Behavioral Intrusion Detection & Lateral Movement Intelligence.

All commands below are for Windows PowerShell. The project uses:

- MongoDB Atlas cluster (`cluster0.l9jmpd5.mongodb.net`, database `ids_project`) configured via backend `.env`
- FastAPI backend server: `localhost:8000`
- Angular frontend development server: `localhost:4200`

## First-time setup

### 1. Create the Python environment and install backend dependencies

```powershell
cd E:\Desktop\paid\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks environment activation, run this once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### 2. Install frontend dependencies

```powershell
cd E:\Desktop\paid\frontend
npm install
```

## Run the application

Open three separate PowerShell terminals and run the commands below.

### Terminal 1 - MongoDB Atlas Configuration (or Local MongoDB)

Configure your `backend\.env` file (copied from `backend\.env.example`, excluded by `.gitignore`):

```text
MONGODB_URI=mongodb+srv://<DB_USERNAME>:<NEW_PASSWORD>@cluster0.l9jmpd5.mongodb.net/ids_project?retryWrites=true&w=majority
MONGO_DB_NAME=ids_project
MONGO_TIMEOUT_MS=10000
```

Both `MONGODB_URI` and `MONGO_URI` are supported. Ensure your IP address is allowed in MongoDB Atlas Network Access and never commit real credentials.

Verify connectivity safely (without printing credentials):

```powershell
cd E:\Desktop\paid\backend
python -c "from src.database import Database; print(Database().verify_connection())"
```

If running against a local MongoDB Windows service instead:

```powershell
Start-Service MongoDB
Get-Service MongoDB
```

### Terminal 2 - FastAPI backend server

```powershell
cd E:\Desktop\paid\backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn src.api:app --host 0.0.0.0 --port 8000 --reload
```

Backend URLs:

- API: <http://localhost:8000>
- Swagger API documentation: <http://localhost:8000/docs>
- ReDoc API documentation: <http://localhost:8000/redoc>

### Terminal 3 - Angular frontend server

```powershell
cd E:\Desktop\paid\frontend
npm start -- --open
```

If the browser does not open automatically, go to <http://localhost:4200>.

To start the frontend without opening a browser:

```powershell
cd E:\Desktop\paid\frontend
npm start
```

## Populate or rebuild the database

Run this once after starting MongoDB, or whenever the source dataset needs to be rebuilt:

```powershell
cd E:\Desktop\paid\backend
.\.venv\Scripts\Activate.ps1
python src\pipeline.py
```

This rebuilds the existing event, alert, and baseline collections. Do not run it if the current MongoDB dashboard data must be preserved.

## Run the complete project after setup

For normal subsequent runs:

1. Start MongoDB in Terminal 1:

   ```powershell
   Start-Service MongoDB
   ```

2. Start the backend in Terminal 2:

   ```powershell
   cd E:\Desktop\paid\backend
   .\.venv\Scripts\Activate.ps1
   python -m uvicorn src.api:app --host 0.0.0.0 --port 8000 --reload
   ```

3. Start the frontend in Terminal 3:

   ```powershell
   cd E:\Desktop\paid\frontend
   npm start
   ```

4. Open <http://localhost:4200>.

## Production frontend build and local static server

Build the Angular frontend:

```powershell
cd E:\Desktop\paid\frontend
npm run build
```

Serve the generated files locally using Python:

```powershell
cd E:\Desktop\paid\frontend
python -m http.server 4200 --directory dist\frontend\browser
```

The production frontend is then available at <http://localhost:4200>. Keep the FastAPI backend running on port `8000` and MongoDB running on port `27017`.

## Analyze a CSV from PowerShell

Historical-baseline mode:

```powershell
curl.exe -X POST http://localhost:8000/api/analyze-csv `
  -F "file=@E:\path\to\traffic.csv" `
  -F "mode=historical"
```

File-only mode:

```powershell
curl.exe -X POST http://localhost:8000/api/analyze-csv `
  -F "file=@E:\path\to\traffic.csv" `
  -F "mode=file-only"
```

The same workflow is available in the Angular sidebar under **CSV Analysis**.

Required CSV columns:

```text
Timestamp, Source_IP, Destination_IP, Source_Port, Destination_Port,
Protocol, Flow_Duration, Total_Packets, Total_Bytes
```

`Label` is optional and is used for reporting only.

## Test the project

Backend tests:

```powershell
cd E:\Desktop\paid\backend
.\.venv\Scripts\Activate.ps1
python -m pytest -q
```

Frontend tests:

```powershell
cd E:\Desktop\paid\frontend
npm test -- --watch=false
```

Frontend production build check:

```powershell
cd E:\Desktop\paid\frontend
npm run build
```

## Stop the project

In each terminal running a server, press:

```text
Ctrl+C
```

To stop MongoDB when it was started as a Windows service:

```powershell
Stop-Service MongoDB
```
