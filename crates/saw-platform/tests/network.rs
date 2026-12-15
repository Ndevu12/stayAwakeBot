//! Tests for the HTTPS client.

use std::path::Path;
use std::time::Duration;

use saw_platform::network::{configuration, curl_version, invocation, last_headers, proxy, quoted, NetworkError, Request, Response, MINIMUM_CURL};

fn request_with_secret() -> Request {
    Request {
        method: "POST".into(),
        url: "https://api.example.com/repos/a/b?x=1".into(),
        headers: vec![("Authorization".into(), "Bearer secret-token-value".into())],
        body: Some(b"{\"secret\": \"body-value\"}".to_vec()),
        timeout: Duration::from_secs(15),
        ..Request::default()
    }
}

#[test]
fn nothing_from_a_request_reaches_the_command_line() {
    let request = request_with_secret();
    let config = configuration(&request, None, Some(Path::new("/s/sent")), Path::new("/s/received"), Path::new("/s/headers")).unwrap();
    let run = invocation(Path::new("/usr/bin/curl"), config.clone());
    let argv = run.args.join(" ");
    let leaked = ["secret-token-value", "api.example.com", "body-value", "/s/sent"].iter().filter(|value| argv.contains(**value)).count();
    assert_eq!(leaked, 0);
    assert!(config.contains("secret-token-value"));
    assert!(run.env.keys().all(|name| name.eq_ignore_ascii_case("SystemRoot")));
}

#[test]
fn only_https_and_clean_headers_are_sent() {
    let mut request = request_with_secret();
    let paths = (Path::new("/r"), Path::new("/h"));
    request.url = "http://api.example.com/".into();
    assert!(matches!(configuration(&request, None, None, paths.0, paths.1), Err(NetworkError::NotHttps)));
    request.url = "https://api.example.com/\nx".replace("\\n", "\n");
    assert!(configuration(&request, None, None, paths.0, paths.1).is_err());
    request = request_with_secret();
    request.headers.push(("X-Injected".into(), "a\r\nHost: evil".into()));
    assert!(matches!(configuration(&request, None, None, paths.0, paths.1), Err(NetworkError::BadRequest(_))));
}

#[test]
fn no_error_repeats_an_address_or_a_header() {
    let mut request = request_with_secret();
    let paths = (Path::new("/r"), Path::new("/h"));
    let mut messages = Vec::new();
    request.url = "http://hooks.example.com/secret-path".into();
    messages.push(configuration(&request, None, None, paths.0, paths.1).unwrap_err().to_string());
    request.url = "https://hooks.example.com/secret-path\tx".into();
    messages.push(configuration(&request, None, None, paths.0, paths.1).unwrap_err().to_string());
    request = request_with_secret();
    request.headers.push(("Authorization".into(), "Bearer secret-path\r\n".into()));
    messages.push(configuration(&request, None, None, paths.0, paths.1).unwrap_err().to_string());
    let proxy = proxy::Proxy { hostport: "secret-path\n".into(), authorization: None };
    messages.push(configuration(&request_with_secret(), Some(&proxy), None, paths.0, paths.1).unwrap_err().to_string());
    messages.push(proxy::parse_proxy("http:/user:secret-path@host").unwrap_err());
    assert_eq!(messages.iter().filter(|m| m.contains("secret-path") || m.contains("hooks.example.com")).count(), 0);
    assert_eq!(messages.len(), 5);
}

#[test]
fn versions_and_headers_are_read() {
    assert_eq!(curl_version("curl 8.7.1 (x86_64-apple-darwin22.0) libcurl/8.7.1"), Some((8, 7, 1)));
    assert_eq!(curl_version("curl 7.55.1 (Windows) libcurl/7.55.1"), Some((7, 55, 1)));
    assert_eq!(curl_version("curl 8.10.0-DEV (x)"), Some((8, 10, 0)));
    assert_eq!(curl_version(""), None);
    assert!(curl_version("curl 7.54.9 (x)").unwrap() < MINIMUM_CURL);
    let dumped = "HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 301\r\nlocation: /b\r\n\r\nHTTP/2 200\r\nX-OAuth-Scopes: repo, workflow\r\nlink: <x>; rel=\"next\"\r\n\r\n";
    let response = Response { status: 200, headers: last_headers(dumped), body: Vec::new() };
    assert_eq!(response.header("x-oauth-scopes"), Some("repo, workflow"));
    assert_eq!(response.header("Link"), Some("<x>; rel=\"next\""));
    assert_eq!(response.header("location"), None);
    assert_eq!(quoted("a\"b\\c\td"), "\"a\\\"b\\\\c\\td\"");
}

#[cfg(unix)]
mod proxy_not_utf8 {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    use saw_platform::network::proxy::{proxy_environment, proxy_for_with};
    use saw_platform::network::system_proxy::SystemProxies;

    const HOST: &str = "osv-vulnerabilities.storage.googleapis.com";

    fn pairs(given: &[(&str, &[u8])]) -> Vec<(OsString, OsString)> {
        given.iter().map(|(name, value)| (OsString::from(name), OsString::from_vec(value.to_vec()))).collect()
    }

    fn no_system_settings() -> Result<SystemProxies, String> {
        Err("the system's proxy settings were read".into())
    }

    #[test]
    fn an_https_proxy_that_is_not_utf8_stops_the_request_before_it_is_sent() {
        for given in [
            pairs(&[("https_proxy", b"http://pr\xffoxy:8080")]),
            pairs(&[("HTTPS_PROXY", b"http://u:p\xff@proxy:8080")]),
            pairs(&[("HTTPS_PROXY", b"http://127.0.0.1:9"), ("https_proxy", b"http://pr\xffoxy:8080")]),
        ] {
            assert_eq!(proxy_environment(HOST, &given), Err("the https proxy setting is not text".to_string()), "{given:?}");
        }
    }

    #[test]
    fn a_proxy_variable_that_is_not_utf8_is_kept_where_it_cannot_change_the_request() {
        let kept = proxy_environment(HOST, &pairs(&[("ftp_proxy", b"http://f\xff:1")])).unwrap();
        assert_eq!(kept, [("ftp_proxy".to_string(), "http://f\u{fffd}:1".to_string())]);
        assert_eq!(proxy_for_with(HOST, &kept, &no_system_settings), Ok(None), "a set proxy variable leaves the system's settings unread");
        let chosen = proxy_environment(HOST, &pairs(&[("HTTPS_PROXY", b"http://pr\xffoxy:8080"), ("https_proxy", b"http://proxy:8080"), ("no_proxy", b"a\xff,b")])).unwrap();
        assert_eq!(proxy_for_with(HOST, &chosen, &no_system_settings).unwrap().map(|proxy| proxy.hostport), Some("proxy:8080".to_string()));
        let around = proxy_environment(HOST, &pairs(&[("https_proxy", b"http://pr\xffoxy:8080"), ("no_proxy", b"googleapis.com")])).unwrap();
        assert_eq!(proxy_for_with(HOST, &around, &no_system_settings), Ok(None));
    }
}
