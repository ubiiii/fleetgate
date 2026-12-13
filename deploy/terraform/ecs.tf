resource "aws_ecs_cluster" "fleetgate" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "fleetd" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
}

locals {
  db_secret_arn = aws_db_instance.fleetgate.master_user_secret[0].secret_arn
}

resource "aws_ecs_task_definition" "fleetd" {
  family                   = "fleetd"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  container_definitions = jsonencode([{
    name      = "fleetd"
    image     = var.image
    essential = true
    command = [
      "serve",
      "-admin-addr", ":8080",
      "-device-addr", ":8443",
      "-store", "postgres",
      "-data-dir", "/tmp/fleetd",
      "-device-hosts", aws_lb.device.dns_name,
    ]
    portMappings = [
      { containerPort = 8080, protocol = "tcp" },
      { containerPort = 8443, protocol = "tcp" },
    ]
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    linuxParameters        = { initProcessEnabled = true }
    # pgx reads PGHOST/PGUSER/PGPASSWORD/...; the DSN only adds TLS settings.
    environment = [
      { name = "FLEETGATE_PG_DSN", value = "sslmode=require" },
      { name = "PGHOST", value = aws_db_instance.fleetgate.address },
      { name = "PGPORT", value = tostring(aws_db_instance.fleetgate.port) },
      { name = "PGDATABASE", value = "fleetgate" },
      { name = "PGUSER", value = "fleetgate" },
    ]
    secrets = concat(
      [for env, _ in local.fleetd_secrets : { name = env, valueFrom = aws_secretsmanager_secret.fleetd[env].arn }],
      [{ name = "PGPASSWORD", valueFrom = "${local.db_secret_arn}:password::" }],
    )
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.fleetd.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "fleetd"
      }
    }
  }])
}

resource "aws_ecs_service" "fleetd" {
  name            = "fleetd"
  cluster         = aws_ecs_cluster.fleetgate.id
  task_definition = aws_ecs_task_definition.fleetd.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.admin.arn
    container_name   = "fleetd"
    container_port   = 8080
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.device.arn
    container_name   = "fleetd"
    container_port   = 8443
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}
