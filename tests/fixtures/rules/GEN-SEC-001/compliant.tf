variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_db_instance" "db" {
  identifier        = "managed"
  engine            = "postgres"
  storage_encrypted = true
  password          = var.db_password
}
