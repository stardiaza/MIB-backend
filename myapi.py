from fastapi import FastAPI, Depends, HTTPException, Security, Request
from fastapi.security.api_key import APIKeyHeader
from sqlalchemy import create_engine, Column, Integer, Float, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from fastapi.middleware.cors import CORSMiddleware
import os
import logging
from datetime import datetime

# --- BIOMEDICAL SECURITY SETUP ---
# In a real app, keep this key in an Environment Variable!
API_KEY = "PASSWORDAPI"
API_KEY_NAME = "X-API-KEY"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)

# HIPAA Requirement: Audit Logging
logging.basicConfig(filename='security_audit.log', level=logging.INFO)

def get_api_key(header_key: str = Security(api_key_header)):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    if header_key == API_KEY:
        # SUCCESS LOG: Essential for tracking who accessed data
        logging.info(f"AUTHORIZED: Successful API Key validation at {timestamp}")
        return header_key
    
    # FAILURE LOG: Essential for security monitoring
    logging.warning(f"UNAUTHORIZED: Invalid API Key attempt at {timestamp}")
    raise HTTPException(
        status_code=403, 
        detail="Could not validate credentials"
    )
# --- DATABASE SETUP ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
db_path = os.path.join(BASE_DIR, "hospital_kpi.db")
DATABASE_URL = f"sqlite:///{db_path}"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- MODELS ---
class Facility(Base):
    __tablename__ = "facilities"
    facility_id = Column(String, primary_key=True)
    facility_name = Column(String)
    state = Column(String)
    city_town = Column(String)
    smd_rate = Column(Float)
    faph30_rate = Column(Float)
    faph7_rate = Column(Float)
    medcont_rate = Column(Float)
    readm_rate = Column(Float)

class KPIByState(Base):
    __tablename__ = "kpi_by_state"
    state_code = Column(String, primary_key=True)
    avg_smd_rate = Column(Float)
    avg_faph30_rate = Column(Float)
    avg_faph7_rate = Column(Float)
    avg_medcont_rate = Column(Float)
    avg_readm_rate = Column(Float)

class MeasurementPeriod(Base):
    __tablename__ = "measurement_periods"
    kpi_name = Column(String, primary_key=True)
    label = Column(String)
    start_date = Column(String)
    end_date = Column(String)
    note = Column(String)

# 3. FastAPI App & CORS
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

from fastapi import Request

@app.middleware("http")
async def audit_log_middleware(request: Request, call_next):
    start_time = datetime.now()
    response = await call_next(request)
    
    # Capture the details of the request
    # HIPAA tip: Never log the actual API_KEY itself, just the fact that it was used
    log_data = {
        "timestamp": start_time.strftime("%Y-%m-%d %H:%M:%S"),
        "method": request.method,
        "url": str(request.url.path),
        "status_code": response.status_code,
        "client_ip": request.client.host
    }
    
    # Log successful vs unsuccessful data access
    if response.status_code == 200:
        logging.info(f"DATA_ACCESS: {log_data}")
    else:
        logging.warning(f"ACCESS_DENIED: {log_data}")
        
    return response

# 4. Endpoints
@app.get("/api/kpi/all")
def get_all_ny_data(db: Session = Depends(get_db), api_key: str = Depends(get_api_key)):
    """Fetches NY data grouped by city for the frontend hierarchy"""
    results = db.query(Facility).filter(Facility.state == "NY").all()
    
    if not results:
        return {"success": True, "data": [], "message": "No data found for NY"}

    # Organising data by City with hyphenated keys for the frontend
    city_grouping = {}
    for f in results:
        # Create a clean hyphenated key for the city (e.g., "NEW-YORK")
        city_key = f.city_town.replace(" ", "-").upper() if f.city_town else "UNKNOWN"
        
        if city_key not in city_grouping:
            city_grouping[city_key] = []
            
        city_grouping[city_key].append({
            "facility": f.facility_name,
            "SMD": f.smd_rate or 0.0,
            "FAPH 30": f.faph30_rate or 0.0,
            "FAPH 7": f.faph7_rate or 0.0,
            "MedCont": f.medcont_rate or 0.0,
            "READM": f.readm_rate or 0.0
        })
    
    return {
        "success": True, 
        "data": city_grouping
    }

@app.get("/api/ny-averages")
def get_ny_averages(db: Session = Depends(get_db), api_key: str = Depends(get_api_key)):
    """Fetches NY averages AND the Measurement Periods for transparency"""
    # 1. Get the numbers
    ny = db.query(KPIByState).filter(KPIByState.state_code == "NY").first()
    
    # 2. Get the dates (Measurement Periods)
    periods = db.query(MeasurementPeriod).all()
    
    if not ny:
        return {"success": False, "message": "NY data not found"}

    # Format periods as a dictionary for easy access
    period_info = {}
    for p in periods:
        period_info[p.kpi_name] = {
            "label": p.label,
            "range": f"{p.start_date} to {p.end_date}",
            "note": p.note
        }

    return {
        "success": True,
        "data": {
            "averages": {
                "SMD": ny.avg_smd_rate,
                "FAPH 30": ny.avg_faph30_rate,
                "FAPH 7": ny.avg_faph7_rate,
                "MedCont": ny.avg_medcont_rate,
                "READM": ny.avg_readm_rate
            },
            "metadata": {
                "measurement_periods": period_info,
                "source": "CMS.gov Healthcare Data",
                "disclaimer": "Data provided for biomedical research purposes."
            }
        }
    }

@app.on_event("shutdown")
def shutdown_event():
    engine.dispose()