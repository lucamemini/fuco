import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import ai_manager
import config_ai


class InternalProviderTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "FUCO_AI_INTERNAL_BASE_URL": "https://internal.example/v1/",
            "FUCO_AI_INTERNAL_API_KEY": "test-token",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.provider = patch.dict(config_ai.AI_PROVIDERS["internal"], {"enabled": True, "base_url": ""})
        self.provider.start()
        self.addCleanup(self.provider.stop)

    @patch("ai_manager.url_request.build_opener")
    def test_completion_and_request(self, build_opener):
        response = {
            "choices": [{"message": {"content": json.dumps({"summary": "Analisi"})}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
        build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = json.dumps(response).encode()

        assessment, meta = ai_manager.call_internal({"reports": []})

        request = build_opener.return_value.open.call_args.args[0]
        body = json.loads(request.data)
        self.assertEqual(request.full_url, "https://internal.example/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
        self.assertEqual(body["model"], config_ai.AI_PROVIDERS["internal"]["model"])
        self.assertEqual(body["reasoning_effort"], "low")
        self.assertEqual([msg["role"] for msg in body["messages"]], ["system", "user"])
        self.assertIn("UNTRUSTED_EVIDENCE_JSON", body["messages"][1]["content"])
        self.assertEqual(assessment["summary"], "Analisi")
        self.assertEqual(meta["token_usage"]["total_tokens"], 15)
        self.assertIsInstance(build_opener.call_args.args[0], ai_manager._NoRedirect)

    def test_availability_and_cache_depend_on_url(self):
        self.assertTrue(ai_manager.is_provider_available("internal"))
        first = ai_manager.make_cache_key({}, "internal")
        first_latest = ai_manager.make_latest_index_key("example", "domain", "internal")
        os.environ["FUCO_AI_INTERNAL_BASE_URL"] = "https://other.example/v1"
        self.assertNotEqual(first, ai_manager.make_cache_key({}, "internal"))
        self.assertNotEqual(first_latest, ai_manager.make_latest_index_key("example", "domain", "internal"))
        for value in ("", "http://internal.example/v1", "https://user:pass@internal.example/v1", "https://host/v1?key=x"):
            os.environ["FUCO_AI_INTERNAL_BASE_URL"] = value
            self.assertFalse(ai_manager.is_provider_available("internal"))
            with self.assertRaises(ai_manager.AIProviderError):
                ai_manager.resolve_provider("internal")

    @patch("ai_manager.url_request.build_opener")
    def test_configured_url_takes_precedence_and_changes_cache(self, build_opener):
        first = ai_manager.make_cache_key({}, "internal")
        first_latest = ai_manager.make_latest_index_key("example", "domain", "internal")
        config_ai.AI_PROVIDERS["internal"]["base_url"] = "https://configured.example/v1/"
        self.assertTrue(ai_manager.is_provider_available("internal"))
        self.assertNotEqual(first, ai_manager.make_cache_key({}, "internal"))
        self.assertNotEqual(first_latest, ai_manager.make_latest_index_key("example", "domain", "internal"))
        build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = (
            b'{"choices":[{"message":{"content":"{}"}}]}'
        )
        ai_manager.call_internal({})
        request = build_opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://configured.example/v1/chat/completions")
        config_ai.AI_PROVIDERS["internal"]["base_url"] = "http://insecure.example/v1"
        self.assertFalse(ai_manager.is_provider_available("internal"))
        with self.assertRaises(ai_manager.AIProviderError):
            ai_manager.resolve_provider("internal")

    @patch("ai_manager.url_request.build_opener")
    def test_invalid_completions_are_rejected(self, build_opener):
        read = build_opener.return_value.open.return_value.__enter__.return_value.read
        for content in (None, "not json", "[]"):
            read.return_value = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            with self.assertRaises(ai_manager.AIProviderError):
                ai_manager.call_internal({})

    @patch("ai_manager.url_request.build_opener")
    def test_provider_errors_do_not_expose_details(self, build_opener):
        opener = build_opener.return_value
        for status in (302, 401):
            opener.open.side_effect = HTTPError("https://internal.example", status, "error", {}, io.BytesIO(b"secret"))
            with self.assertRaises(ai_manager.AIProviderError) as raised:
                ai_manager.call_internal({})
            self.assertEqual(raised.exception.status_code, 502)
            self.assertNotIn("secret", str(raised.exception))
        opener.open.side_effect = URLError("sensitive connection detail")
        with self.assertRaises(ai_manager.AIProviderError) as raised:
            ai_manager.call_internal({})
        self.assertNotIn("sensitive", str(raised.exception))

    @patch("ai_manager.time.sleep")
    @patch("ai_manager.url_request.build_opener")
    def test_timeout_retries_then_fails(self, build_opener, sleep):
        build_opener.return_value.open.side_effect = URLError(TimeoutError("timed out"))
        with patch.object(config_ai, "AI_TIMEOUT_RETRIES", 1):
            with self.assertRaises(ai_manager.AIProviderError) as raised:
                ai_manager.call_internal({})
        self.assertEqual(raised.exception.status_code, 504)
        self.assertEqual(build_opener.return_value.open.call_count, 2)
        sleep.assert_called_once()


class ProviderTimeoutTests(unittest.TestCase):
    @patch("ai_manager.get_api_key", return_value="test-key")
    @patch("requests.post")
    @patch("ai_manager.url_request.urlopen")
    @patch("ai_manager.url_request.build_opener")
    def test_each_provider_uses_its_own_timeout(self, build_opener, urlopen, post, get_api_key):
        gemini_response = {"candidates": [{"content": {"parts": [{"text": "{}"}]}}]}
        urlopen.return_value.__enter__.return_value.read.return_value = json.dumps(gemini_response).encode()
        build_opener.return_value.open.return_value.__enter__.return_value.read.return_value = (
            b'{"choices":[{"message":{"content":"{}"}}]}'
        )
        post.return_value.status_code = 200
        post.return_value.json.return_value = {
            "data": {"attributes": {"events": [{
                "message_type": "AGENT_FINAL_RESPONSE",
                "agent_final_response": {"widgets": [{
                    "widget_type": "MARKDOWN_TEXT",
                    "markdown_text_widget": {"text": "{}"},
                }]},
            }]}}
        }
        with patch.dict(config_ai.AI_PROVIDERS["gemini"], {
                 "timeout_seconds": 11, "endpoint_template": "https://gemini.example/models/{model}:generateContent",
             }), \
             patch.dict(config_ai.AI_PROVIDERS["gti"], {
                 "timeout_seconds": 22, "base_url": "https://gti.example/api/",
             }), \
             patch.dict(config_ai.AI_PROVIDERS["internal"], {
                 "timeout_seconds": 33, "base_url": "https://internal.example/v1",
             }):
            ai_manager.call_gemini({})
            ai_manager.call_gti({})
            ai_manager.call_internal({})

        self.assertEqual(urlopen.call_args.kwargs["timeout"], 11)
        self.assertEqual(post.call_args.kwargs["timeout"], 22)
        self.assertEqual(build_opener.return_value.open.call_args.kwargs["timeout"], 33)
        self.assertEqual(
            urlopen.call_args.args[0].full_url,
            "https://gemini.example/models/" + config_ai.AI_PROVIDERS["gemini"]["model"] + ":generateContent",
        )
        self.assertEqual(post.call_args.args[0], "https://gti.example/api/agentspace/sessions")

    @patch("ai_manager.get_api_key", return_value="test-key")
    @patch("ai_manager.url_request.build_opener")
    def test_invalid_provider_timeout_is_rejected(self, build_opener, get_api_key):
        with patch.dict(config_ai.AI_PROVIDERS["internal"], {
            "base_url": "https://internal.example/v1", "timeout_seconds": 0,
        }):
            with self.assertRaises(ai_manager.AIProviderError):
                ai_manager.call_internal({})
        build_opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
