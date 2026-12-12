resource "aws_cloudtrail" "t" {
  name                  = "main"
  s3_bucket_name        = "trail-logs"
  is_multi_region_trail = true
}
