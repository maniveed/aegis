locals {
  name_prefix = "aegis-${var.environment}"
}

module "tagging" {
  source = "../../modules/tagging"

  environment = var.environment
  owner       = var.owner
}

module "network" {
  source = "../../modules/network"

  name_prefix         = local.name_prefix
  aws_region          = var.aws_region
  vpc_cidr            = var.vpc_cidr
  availability_zones  = var.availability_zones
  public_subnet_cidrs = var.public_subnet_cidrs
  app_subnet_cidrs    = var.app_subnet_cidrs
  data_subnet_cidrs   = var.data_subnet_cidrs
  tags                = module.tagging.tags
}

module "identity" {
  source = "../../modules/identity"

  name_prefix                 = local.name_prefix
  aws_region                  = var.aws_region
  deletion_protection         = true
  create_github_oidc_provider = var.create_github_oidc_provider
  tags                        = module.tagging.tags
}

module "data" {
  source = "../../modules/data"

  name_prefix                = local.name_prefix
  aws_region                 = var.aws_region
  vpc_id                     = module.network.vpc_id
  data_subnet_ids            = module.network.data_subnet_ids
  app_subnet_cidrs           = var.app_subnet_cidrs
  rds_monitoring_role_arn    = module.identity.rds_monitoring_role_arn
  rds_instance_class         = "db.t4g.small"
  rds_allocated_storage_gb   = 50
  rds_multi_az               = true
  redis_node_type            = "cache.t4g.micro"
  redis_multi_az             = true
  backup_retention_days      = 14
  audit_retention_days       = 365
  audit_object_lock_mode     = "COMPLIANCE"
  deletion_protection        = true
  tags                       = module.tagging.tags
}

module "compute" {
  source = "../../modules/compute"

  name_prefix            = local.name_prefix
  aws_region             = var.aws_region
  vpc_id                 = module.network.vpc_id
  vpc_cidr               = module.network.vpc_cidr
  public_subnet_ids      = module.network.public_subnet_ids
  app_subnet_ids         = module.network.app_subnet_ids
  ecs_execution_role_arn = module.identity.ecs_execution_role_arn
  ecs_task_role_arn      = module.identity.ecs_task_role_arn
  kms_key_arn            = module.data.data_kms_key_arn
  access_logs_bucket_id  = module.data.access_logs_bucket_id
  audit_worm_bucket_id   = module.data.audit_worm_bucket_id
  acm_certificate_arn    = var.acm_certificate_arn
  cognito_jwks_url       = module.identity.cognito_jwks_url
  cognito_issuer_url     = module.identity.cognito_issuer_url
  postgres_endpoint      = module.data.postgres_endpoint
  redis_primary_endpoint = module.data.redis_primary_endpoint
  redis_auth_secret_arn  = module.data.redis_auth_secret_arn
  api_image              = var.api_image
  api_desired_count      = 2
  api_max_count          = 6
  deletion_protection    = true
  environment_name       = var.environment
  tags                   = module.tagging.tags
}

module "observability" {
  source = "../../modules/observability"

  name_prefix          = local.name_prefix
  aws_region           = var.aws_region
  kms_key_arn          = module.data.data_kms_key_arn
  ecs_cluster_name     = module.compute.ecs_cluster_name
  ecs_api_service_name = module.compute.ecs_api_service_name
  alb_arn_suffix       = module.compute.alb_arn_suffix
  postgres_instance_id = module.data.postgres_instance_id
  monthly_budget_usd   = var.monthly_budget_usd
  alert_email          = var.alert_email
  tags                 = module.tagging.tags
}
