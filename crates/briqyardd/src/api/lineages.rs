//! Host-local volume lineage listing and deletion.

use super::*;

#[derive(Deserialize)]
pub(super) struct TeamQuery {
    team: Option<String>,
}

pub(super) async fn list_lineages(
    State(st): S,
    Query(query): Query<TeamQuery>,
) -> Result<Json<Vec<api::Lineage>>, AppError> {
    Ok(Json(
        st.mgr
            .list_lineages(query.team.as_deref())
            .await
            .map_err(MError::from)?,
    ))
}

pub(super) async fn get_lineage(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::Lineage>, AppError> {
    match st.mgr.get_lineage(&id).await.map_err(MError::from)? {
        Some(lineage) => Ok(Json(lineage)),
        None => Err(MError::NotFound.into()),
    }
}

pub(super) async fn delete_lineage(
    State(st): S,
    Path(id): Path<String>,
) -> Result<Json<api::Lineage>, AppError> {
    st.mgr.delete_lineage(&id).await?;
    let lineage = st
        .mgr
        .get_lineage(&id)
        .await
        .map_err(MError::from)?
        .unwrap_or_else(|| api::Lineage {
            id,
            state: "deleted".into(),
            ..Default::default()
        });
    Ok(Json(lineage))
}
