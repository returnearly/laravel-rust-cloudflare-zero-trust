/// Current unix timestamp using Laravel's clock (supports time travel in tests).
pub fn unix_timestamp() -> i64 {
    laravel::now().timestamp().as_second()
}
