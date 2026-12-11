"""
Fence reads IndexD records as the caller, so IndexD can hide records the caller
isn't allowed to see.
"""

import json
from unittest import mock

import pytest

from fence.blueprints.data.bulk_helpers import process_bulk_signed_urls
from fence.blueprints.data.indexd import (
    BlankIndex,
    BulkIndexedFiles,
    BulkIndexedRecords,
    IndexedFile,
)
from fence.config import config
from fence.errors import NotFound, Unauthorized


class Response:
    def __init__(self, data, status_code=200):
        self.data = data
        self.status_code = status_code
        self.text = str(data)

    def json(self):
        return self.data


BEARER = {"Authorization": "Bearer caller-token"}
RECORD = {"did": "dg.TEST/1", "urls": ["s3://bucket/key"], "authz": ["/programs/p"]}


@pytest.mark.parametrize(
    "request_headers, sent_headers",
    [
        (BEARER, BEARER),
        ({}, {}),
        ({"Authorization": "Basic abc"}, {}),
        # Fence's own authz (get_jwt) treats a DPoP-scheme caller as anonymous
        ({"Authorization": "DPoP caller-token"}, {}),
    ],
)
def test_indexed_file_reads_indexd_as_the_caller(app, request_headers, sent_headers):
    with app.test_request_context(headers=request_headers):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get", return_value=Response(RECORD)
        ) as get:
            assert IndexedFile("dg.TEST/1").index_document == RECORD
    assert get.call_args.kwargs["headers"] == sent_headers


def test_indexed_file_maps_a_rejected_token_to_401(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get",
            return_value=Response({"error": "x"}, 401),
        ):
            with pytest.raises(Unauthorized):
                IndexedFile("dg.TEST/1").index_document


def test_bulk_reads_send_the_callers_token(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.post",
            return_value=Response([RECORD]),
        ) as post:
            assert BulkIndexedFiles(["dg.TEST/1"]).index_document == {
                "dg.TEST/1": RECORD
            }
            assert BulkIndexedRecords(["dg.TEST/1"]).bulk_indexed_records == {
                "dg.TEST/1": RECORD
            }
    assert [c.kwargs["headers"] for c in post.call_args_list] == [BEARER, BEARER]


def test_bulk_reads_map_a_rejected_token_to_401(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.post",
            return_value=Response({"error": "x"}, 401),
        ):
            with pytest.raises(Unauthorized):
                BulkIndexedFiles(["dg.TEST/1"]).index_document
            with pytest.raises(Unauthorized):
                BulkIndexedRecords(["dg.TEST/1"]).bulk_indexed_records


def test_blank_index_reads_an_existing_record_as_the_caller(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get",
            return_value=Response({"did": "dg.TEST/blank"}),
        ) as get:
            BlankIndex(uploader="someone", guid="dg.TEST/blank")
    assert get.call_args.kwargs["headers"] == BEARER


class Arborist:
    """Arborist stand-in that grants fence read-storage on the given resources."""

    def __init__(self, granted):
        self.granted = set(granted)
        self.jwts = []

    def auth_mapping(self, username=None, jwt=None):
        self.jwts.append(jwt)
        return {
            resource: [{"service": "fence", "method": "read-storage"}]
            for resource in self.granted
        }

    def auth_request(self, jwt, service, methods, resources, user_id=None):
        self.jwts.append(jwt)
        return all(resource in self.granted for resource in resources)


def test_bulk_signing_reports_a_hidden_record_as_missing(app):
    """
    IndexD leaves a hidden record out of the bulk response, so the bulk signing
    and authz added in 2026.12 report it as 404, the same as a missing GUID.
    """
    arborist = Arborist({"/programs/p"})
    bulk = BulkIndexedFiles(["dg.TEST/1", "dg.TEST/hidden"])
    with mock.patch.object(app, "arborist", arborist):
        with app.test_request_context(headers=BEARER):
            with mock.patch(
                "fence.blueprints.data.indexd.requests.post",
                return_value=Response([RECORD]),
            ) as post:
                with mock.patch.object(
                    BulkIndexedFiles, "_get_signed_urls", return_value="https://signed"
                ):
                    result = process_bulk_signed_urls(
                        bulk,
                        protocol="s3",
                        expires_in=3600,
                        force_signed_url=True,
                        r_pays_project=None,
                        users_from_passports=None,
                        acl_authorization_check=lambda file_id: False,
                    )
    assert post.call_args.kwargs["headers"] == BEARER
    assert result.signed_urls == [
        {"drs_object_id": "dg.TEST/1", "url": "https://signed"}
    ]
    assert result.failed_guids == [
        {"error_code": 404, "object_ids": ["dg.TEST/hidden"]}
    ]
    assert set(arborist.jwts) == {"caller-token"}


CALLER = {"context": {"user": {"name": "alice"}}}
OWN_BLANK = {
    "did": "dg.TEST/blank",
    "uploader": "alice",
    "authz": [],
    "acl": [],
    "urls": [],
}


@pytest.mark.parametrize(
    "service_read",
    [
        Response({**OWN_BLANK, "authz": ["/programs/p"]}),
        Response({"error": "x"}, 404),
    ],
    ids=["has-authz", "missing"],
)
def test_service_read_keeps_other_hidden_records_hidden(app, service_read):
    """Only a record without authz whose uploader is the caller comes back."""
    with app.test_request_context(headers=BEARER):
        with mock.patch("fence.blueprints.data.indexd.current_token", CALLER):
            with mock.patch(
                "fence.blueprints.data.indexd.requests.get",
                side_effect=[Response({"error": "x"}, 404), service_read],
            ) as get:
                with pytest.raises(NotFound):
                    BlankIndex(uploader="alice", guid="dg.TEST/blank")
    assert get.call_args.kwargs["auth"] == (
        config["INDEXD_USERNAME"],
        config["INDEXD_PASSWORD"],
    )


def test_no_service_read_without_credentials(app, monkeypatch):
    monkeypatch.setitem(config, "INDEXD_PASSWORD", None)
    with app.test_request_context(headers=BEARER):
        with mock.patch("fence.blueprints.data.indexd.current_token", CALLER):
            with mock.patch(
                "fence.blueprints.data.indexd.requests.get",
                return_value=Response({"error": "x"}, 404),
            ) as get:
                with pytest.raises(NotFound):
                    IndexedFile("dg.TEST/blank").index_document
    assert get.call_count == 1


@pytest.mark.parametrize(
    "method, endpoint",
    [
        ("post", "/data/upload"),
        ("post", "/data/multipart/init"),
        ("get", "/data/upload/dg.TEST/blank?file_name=blank.txt"),
    ],
)
@pytest.mark.parametrize("own", [True, False], ids=["own", "someone-elses"])
def test_uploader_reaches_their_own_hidden_blank_record(
    app,
    client,
    auth_client,
    encoded_creds_jwt,
    user_client,
    aws_signed_url,
    method,
    endpoint,
    own,
):
    """
    IndexD hides records without authz, so the caller's own read 404s. Fence's
    service read finds the caller's own blank record and the uploader checks
    pass; someone else's blank record stays a 404.
    """
    record = {
        **OWN_BLANK,
        "file_name": "blank.txt",
        "uploader": user_client.username if own else "someone_else",
    }
    caller_headers = {"Authorization": "Bearer " + encoded_creds_jwt.jwt}

    def indexd_get(url, headers=None, auth=None):
        if auth:
            return Response(record)
        assert headers == caller_headers
        return Response({"error": "x"}, 404)

    with mock.patch(
        "fence.blueprints.data.indexd.requests", new_callable=mock.Mock
    ) as indexd_requests, mock.patch(
        "gen3authz.client.arborist.client.httpx.Client.request",
        return_value=Response({"auth": True}),
    ), mock.patch(
        "fence.blueprints.data.indexd.BlankIndex.init_multipart_upload",
        return_value="test-upload-id",
    ):
        indexd_requests.get.side_effect = indexd_get
        response = getattr(client, method)(
            endpoint,
            headers={**caller_headers, "Content-Type": "application/json"},
            data=json.dumps({"file_name": "blank.txt", "guid": "dg.TEST/blank"}),
        )
    created = 201 if method == "post" else 200
    assert response.status_code == (created if own else 404)
