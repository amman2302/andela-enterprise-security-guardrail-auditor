resource "aws_db_instance" "db" {
  identifier        = "hardcoded"
  engine            = "postgres"
  storage_encrypted = true
  password          = "Sup3rS3cretFixture!"
}
