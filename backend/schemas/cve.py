from pydantic import BaseModel


class CVEProjectInfo(BaseModel):
    vendor: str = "VENDOR_NAME"
    product: str = "PRODUCT_NAME"
    version: str = "0.0.0"
    repo_url: str = ""
    assigner_org_id: str = ""
    assigner_short_name: str = ""
