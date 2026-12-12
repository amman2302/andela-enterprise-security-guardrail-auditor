resource "aws_cloudtrail" "t" {
  name           = "off"
  s3_bucket_name = "trail-logs"
  enable_logging = false
}
