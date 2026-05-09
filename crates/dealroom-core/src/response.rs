use crate::ApiEnvelope;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use axum::http::StatusCode;

impl<T: Serialize> IntoResponse for ApiEnvelope<T> {
    fn into_response(self) -> Response {
        let status = if self.ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, Json(self)).into_response()
    }
}
