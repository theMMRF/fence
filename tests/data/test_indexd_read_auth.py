"""
Fence reads IndexD records as the caller, so IndexD can hide records the caller
isn't allowed to see. Blank upload records are read with Fence's own IndexD
credentials.
"""

from unittest import mock

import pytest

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
    [(BEARER, BEARER), ({}, {}), ({"Authorization": "Basic abc"}, {})],
)
def test_indexed_file_reads_indexd_as_the_caller(app, request_headers, sent_headers):
    with app.test_request_context(headers=request_headers):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get", return_value=Response(RECORD)
        ) as get:
            assert IndexedFile("dg.TEST/1").index_document == RECORD
    assert get.call_args.kwargs["headers"] == sent_headers


@pytest.mark.parametrize(
    "status, error", [(404, NotFound), (401, Unauthorized)]
)
def test_indexed_file_maps_indexd_read_errors(app, status, error):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get",
            return_value=Response({"error": "x"}, status),
        ):
            with pytest.raises(error):
                IndexedFile("dg.TEST/1").index_document


def test_bulk_reads_send_the_callers_token(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.post", return_value=Response([RECORD])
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


def test_blank_index_reads_an_existing_record_with_fence_credentials(app):
    with app.test_request_context(headers=BEARER):
        with mock.patch(
            "fence.blueprints.data.indexd.requests.get",
            return_value=Response({"did": "dg.TEST/blank"}),
        ) as get:
            BlankIndex(uploader="someone", guid="dg.TEST/blank")
    assert get.call_args.kwargs["auth"] == (
        config["INDEXD_USERNAME"],
        config["INDEXD_PASSWORD"],
    )
