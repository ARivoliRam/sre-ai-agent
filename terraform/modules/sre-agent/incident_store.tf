############### Incident engine data store #################
# Small single-instance RDS PostgreSQL (source of truth for incidents, signals, the ADO outbox and history) plus the SQS
# signal queue and its dead-letter queue. The engine itself is in incident_engine.tf.

resource "random_password" "strands_db" {
  count = local.strands_db_enabled ? 1 : 0

  length  = 32
  special = false
}

resource "random_password" "incident_db" {
  count = local.incident_store_enabled ? 1 : 0

  length  = 32
  special = false # RDS rejects / @ " and space; 32 alphanumerics is ample.
}

resource "aws_db_subnet_group" "incident_store" {
  count = local.incident_store_enabled ? 1 : 0

  name       = "${var.cluster_name}-incident-store"
  subnet_ids = var.subnet_ids
  tags       = var.tags
}

# Pods (including those on custom-networking secondary subnets) use the node security group.
resource "aws_security_group" "incident_store" {
  count = local.incident_store_enabled ? 1 : 0

  name        = "${var.cluster_name}-incident-store"
  description = "PostgreSQL for the incident engine, reachable from EKS nodes and pods only"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "incident_store_from_nodes" {
  count = local.incident_store_enabled ? 1 : 0

  security_group_id            = aws_security_group.incident_store[0].id
  referenced_security_group_id = var.node_security_group_id
  description                  = "PostgreSQL from EKS nodes and pods"
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  tags                         = var.tags
}

resource "aws_db_instance" "incident_store" {
  count = local.incident_store_enabled ? 1 : 0

  identifier     = "${var.cluster_name}-incident-store"
  engine         = "postgres"
  engine_version = var.incident_engine.db_engine_version
  instance_class = var.incident_engine.db_instance_class

  allocated_storage     = var.incident_engine.db_allocated_storage
  max_allocated_storage = var.incident_engine.db_max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true

  db_name  = "incidents"
  username = "incident_engine"
  password = random_password.incident_db[0].result

  multi_az               = var.incident_engine.db_multi_az
  db_subnet_group_name   = aws_db_subnet_group.incident_store[0].name
  vpc_security_group_ids = [aws_security_group.incident_store[0].id]
  publicly_accessible    = false

  backup_retention_period         = var.incident_engine.db_backup_retention_days
  copy_tags_to_snapshot           = true
  deletion_protection             = var.incident_engine.db_deletion_protection
  skip_final_snapshot             = false
  final_snapshot_identifier       = "${var.cluster_name}-incident-store-final"
  auto_minor_version_upgrade      = true
  enabled_cloudwatch_logs_exports = ["postgresql"]

  tags = var.tags
}

# Break-glass copy of the connection details; the engine reads the Kubernetes secret in incident_engine.tf.
resource "aws_secretsmanager_secret" "incident_db" {
  count = local.incident_store_enabled ? 1 : 0

  name        = "${var.cluster_name}/incident-engine/db"
  description = "Incident engine PostgreSQL credentials for ${var.cluster_name}"
  tags        = var.tags
}

resource "aws_secretsmanager_secret_version" "incident_db" {
  count = local.incident_store_enabled ? 1 : 0

  secret_id = aws_secretsmanager_secret.incident_db[0].id
  secret_string = jsonencode({
    username = aws_db_instance.incident_store[0].username
    password = random_password.incident_db[0].result
    host     = aws_db_instance.incident_store[0].address
    port     = aws_db_instance.incident_store[0].port
    dbname   = aws_db_instance.incident_store[0].db_name
  })
}

resource "aws_sqs_queue" "incident_signals_dlq" {
  count = local.incident_engine_enabled ? 1 : 0

  name                      = "${var.cluster_name}-incident-signals-dlq"
  message_retention_seconds = 1209600 # 14 days: time to inspect and redrive poison messages
  sqs_managed_sse_enabled   = true
  tags                      = var.tags
}

resource "aws_sqs_queue" "incident_signals" {
  count = local.incident_engine_enabled ? 1 : 0

  name                       = "${var.cluster_name}-incident-signals"
  visibility_timeout_seconds = 120
  receive_wait_time_seconds  = 10
  message_retention_seconds  = 345600 # 4 days: rides out an engine outage over a long weekend
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.incident_signals_dlq[0].arn
    maxReceiveCount     = 5
  })

  tags = var.tags
}
