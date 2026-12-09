locals {
  tags = {
    Project     = var.project
    Environment = var.environment
    Owner       = var.owner
    CostCenter  = var.cost_center
    DataClass   = var.data_class
    ManagedBy   = "terraform"
  }
}
