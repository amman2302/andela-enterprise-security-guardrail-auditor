resource "aws_db_instance" "db" {
  identifier        = "enc-db"
  engine            = "postgres"
  storage_encrypted = true
}
