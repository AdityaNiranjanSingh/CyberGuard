from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import Optional

class BootstrapCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=12, max_length=128)
    bootstrap_token: str = Field(min_length=20, max_length=256)

class LoginInput(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=12, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")

class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    asset_type: str = Field(default="Web application", max_length=60)
    target: str = Field(min_length=1, max_length=255)
    environment: str = Field(default="Lab", max_length=40)
    owner: str = Field(default="", max_length=120)
    authorization_confirmed: bool

class AssetOut(AssetCreate):
    id: int
    model_config = ConfigDict(from_attributes=True)

class FindingCreate(BaseModel):
    title: str = Field(min_length=3, max_length=220)
    description: str = Field(default="", max_length=5000)
    severity: str = Field(default="Medium", pattern="^(None|Low|Medium|High|Critical)$")
    cvss_score: Optional[float] = Field(default=None, ge=0, le=10)
    cvss_vector: str = Field(default="", max_length=180)
    status: str = Field(default="Open", pattern="^(Open|In Progress|Fixed|Accepted)$")
    source: str = Field(default="Manual", max_length=40)
    cve: str = Field(default="", max_length=50)
    remediation: str = Field(default="", max_length=5000)
    asset_id: Optional[int] = None

class FindingUpdate(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(Open|In Progress|Fixed|Accepted)$")
    severity: Optional[str] = Field(default=None, pattern="^(None|Low|Medium|High|Critical)$")
    remediation: Optional[str] = Field(default=None, max_length=5000)
    description: Optional[str] = Field(default=None, max_length=5000)

class FindingOut(FindingCreate):
    id: int
    asset_name: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)
