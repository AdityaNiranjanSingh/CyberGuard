from pydantic import BaseModel, Field, ConfigDict
from typing import Optional

class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    asset_type: str = "Web application"
    target: str = Field(min_length=1, max_length=255)
    environment: str = "Lab"
    owner: str = ""
    authorization_confirmed: bool

class AssetOut(AssetCreate):
    id: int
    model_config = ConfigDict(from_attributes=True)

class FindingCreate(BaseModel):
    title: str = Field(min_length=3, max_length=220)
    description: str = ""
    severity: str = "Medium"
    cvss_score: float = Field(default=0, ge=0, le=10)
    cvss_vector: str = ""
    status: str = "Open"
    source: str = "Manual"
    cve: str = ""
    remediation: str = ""
    asset_id: Optional[int] = None

class FindingUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    remediation: Optional[str] = None
    description: Optional[str] = None

class FindingOut(FindingCreate):
    id: int
    asset_name: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)
