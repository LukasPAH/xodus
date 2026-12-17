use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MSATokenRequest {
    pub client_id: String,
    #[serde(default)]
    pub allow_ui: bool,
    #[serde(default, alias = "MSAFullTrust")]
    pub msa_full_trust: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MSATokenResponse {
    pub token: String,
    pub expiry: i64,
    pub device_rps: String,
    pub device_expiry: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenAndSignatureRequest {
    pub client_id: String,
    pub title_id: u32,
    pub relying_party: String,
    pub method: String,
    pub path_and_query: String,
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub force_refresh: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TokenAndSignatureResponse {
    pub token: String,
    pub signature: String,
    pub xuid: String,
    pub expiry: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_and_signature_request_from_xgameruntime() {
        let xml = r#"<?xml version="1.0"?>
<TokenAndSignatureRequest>
  <ClientId>0000000040159362</ClientId>
  <TitleId>896928775</TitleId>
  <RelyingParty>http://xboxlive.com</RelyingParty>
  <Method>GET</Method>
  <PathAndQuery>/users/me?a=1&amp;b=2</PathAndQuery>
  <Headers/>
  <Body>e30=</Body>
  <ForceRefresh>false</ForceRefresh>
</TokenAndSignatureRequest>
"#;
        let req: TokenAndSignatureRequest = quick_xml::de::from_str(xml).unwrap();
        assert_eq!(req.client_id, "0000000040159362");
        assert_eq!(req.title_id, 896928775);
        assert_eq!(req.relying_party, "http://xboxlive.com");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path_and_query, "/users/me?a=1&b=2");
        assert_eq!(req.headers, "");
        assert_eq!(req.body, "e30=");
        assert!(!req.force_refresh);

        let xml = xml.replace("<Headers/>", "<Headers></Headers>");
        let req: TokenAndSignatureRequest = quick_xml::de::from_str(&xml).unwrap();
        assert_eq!(req.headers, "");
    }

    #[test]
    fn token_and_signature_response_layout() {
        let xml = quick_xml::se::to_string(&TokenAndSignatureResponse {
            token: "XBL3.0 x=1;a.b".into(),
            signature: "c2ln".into(),
            xuid: "2535".into(),
            expiry: 5,
        })
        .unwrap();
        assert_eq!(
            xml,
            "<TokenAndSignatureResponse><Token>XBL3.0 x=1;a.b</Token><Signature>c2ln</Signature>\
             <Xuid>2535</Xuid><Expiry>5</Expiry></TokenAndSignatureResponse>"
        );
    }
}
