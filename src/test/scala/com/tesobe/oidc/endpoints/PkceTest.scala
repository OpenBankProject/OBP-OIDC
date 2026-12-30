/*
 * Copyright (c) 2026 TESOBE
 *
 * This file is part of OBP-OIDC.
 *
 * OBP-OIDC is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * OBP-OIDC is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with OBP-OIDC. If not, see <http://www.gnu.org/licenses/>.
 */

package com.tesobe.oidc.endpoints

import cats.effect.{IO, Ref}
import cats.effect.unsafe.implicits.global
import com.tesobe.oidc.auth.{CodeService, MockAuthService, Pkce}
import com.tesobe.oidc.config.{DatabaseConfig, OidcConfig, ServerConfig}
import com.tesobe.oidc.models._
import com.tesobe.oidc.ratelimit.{InMemoryRateLimitService, RateLimitConfig}
import com.tesobe.oidc.stats.StatsService
import com.tesobe.oidc.tokens.JwtService
import io.circe.parser.decode
import org.http4s._
import org.http4s.implicits._
import org.http4s.server.Router
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

/** PKCE (RFC 7636): a code issued for a code_challenge is exchanged only with its code_verifier, and a
  * code issued without one only by an authenticated client. Each test acts out a misuse and checks that it fails.
  */
class PkceTest extends AnyFlatSpec with Matchers {

  private val clientId = "test-client"
  private val redirectUri = "https://example.com/callback" // registered in MockAuthService

  // Computed outside this code base (Python hashlib), so the test does not check the code against itself.
  private val verifier = "aaaaaaaaaaaaaaaaaaaa-._~BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
  private val challenge = "FTkqcH8gW1Vwh2HVtkPAQj-Ouk2nSzxnx_r8Er9MaTY"
  private val otherVerifier = "c" * 43

  private val testConfig = OidcConfig(
    issuer = "http://localhost:9000/obp-oidc",
    server = ServerConfig("localhost", 9000),
    database = DatabaseConfig("localhost", 5432, "test", "test", "test"),
    adminDatabase = DatabaseConfig("localhost", 5432, "test", "test_admin", "test_admin"),
    keyId = "test-key-1",
    tokenExpirationSeconds = 3600,
    codeExpirationSeconds = 600,
    registrationUrl = Some("http://localhost:5174/register")
  )

  private val consent = ObpConsent(
    consentId = "consent-ok",
    status = "ACCEPTED",
    consentRequestId = Some("consent-request-1"),
    consumerId = "consumer-1",
    clientId = Some(clientId),
    userId = "user-id-alice",
    username = "alice123",
    provider = "obp-test"
  )

  private def createApp: IO[HttpApp[IO]] = createApp(testConfig)

  private def createApp(config: OidcConfig): IO[HttpApp[IO]] =
    for {
      authService <- IO(MockAuthService(Map(consent.consentId -> consent)))
      codeService <- CodeService(config)
      jwtService <- JwtService(config)
      statsService <- StatsService()
      rateLimitService <- InMemoryRateLimitService(RateLimitConfig())
      consentChallengesRef <- Ref.of[IO, Map[String, ConsentChallenge]](Map.empty)
      pendingAuthorizationsRef <- Ref.of[IO, Map[String, PendingAuthorization]](Map.empty)
      authEndpoint = AuthEndpoint(authService, codeService, statsService, rateLimitService, config, jwtService, consentChallengesRef, pendingAuthorizationsRef)
      tokenEndpoint = TokenEndpoint(authService, codeService, jwtService, config, statsService)
      discoveryEndpoint = DiscoveryEndpoint(config)
    } yield Router("/" -> authEndpoint.routes, "/" -> tokenEndpoint.routes, "/" -> discoveryEndpoint.routes).orNotFound

  private def locationOf(response: Response[IO]): Uri =
    Uri.unsafeFromString(response.headers.get(CIString("Location")).map(_.head.value).getOrElse(fail("no redirect")))

  private def authorizeUri(extra: (String, String)*): Uri =
    (Seq("response_type" -> "code", "client_id" -> clientId, "redirect_uri" -> redirectUri, "scope" -> "openid", "state" -> "s1") ++ extra)
      .foldLeft(uri"/obp-oidc/auth")((uri, kv) => uri.withQueryParam(kv._1, kv._2))

  private val withChallenge = Seq("code_challenge" -> challenge, "code_challenge_method" -> "S256")

  /** Sign in through the login form opened with `authorizeParams` and return the code sent to the client. */
  private def codeFor(app: HttpApp[IO], authorizeParams: (String, String)*): IO[String] =
    for {
      opened <- app(Request[IO](Method.GET, authorizeUri(authorizeParams: _*)))
      body <- opened.as[String]
      authRequestId = "name=\"auth_request_id\" value=\"([^\"]+)\"".r
        .findFirstMatchIn(body).map(_.group(1)).getOrElse(fail(s"no login form: $body"))
      cookie = opened.cookies.find(_.name == s"obp_oidc_auth_$authRequestId").getOrElse(fail("no binding cookie"))
      signedIn <- app(Request[IO](Method.POST, uri"/obp-oidc/auth")
        .withEntity(UrlForm("username" -> "alice123", "password" -> "secret123456", "provider" -> "obp-test", "auth_request_id" -> authRequestId))
        .addCookie(cookie.name, cookie.content))
    } yield locationOf(signedIn).query.params.getOrElse("code", fail("no code"))

  /** POST /token for `code`; returns the status and the error, if any. */
  private def exchange(app: HttpApp[IO], code: String, fields: (String, String)*): IO[(Status, Option[String])] =
    for {
      response <- app(Request[IO](Method.POST, uri"/obp-oidc/token").withEntity(UrlForm(
        (Seq("grant_type" -> "authorization_code", "code" -> code, "redirect_uri" -> redirectUri, "client_id" -> clientId) ++ fields): _*)))
      body <- response.as[String]
    } yield (response.status, decode[OidcError](body).toOption.map(_.error))

  private val secret = "client_secret" -> "test-secret"

  "Pkce.verifies" should "accept the verifier of a challenge computed elsewhere, and nothing else" in {
    Pkce.verifies(verifier, challenge) should be(true)
    Pkce.verifies(otherVerifier, challenge) should be(false)
    Pkce.verifies(verifier.take(42), Pkce.S256) should be(false)
    Pkce.verifies(challenge, challenge) should be(false)
  }

  "The discovery document" should "say that S256 is the code challenge method" in {
    (for {
      app <- createApp
      response <- app(Request[IO](Method.GET, uri"/obp-oidc/.well-known/openid-configuration"))
      body <- response.as[String]
    } yield decode[OidcConfiguration](body).map(_.code_challenge_methods_supported) should be(Right(List("S256")))).unsafeRunSync()
  }

  "GET /auth" should "refuse the plain method, and a challenge without a method (which means plain)" in {
    (for {
      app <- createApp
      plain <- app(Request[IO](Method.GET, authorizeUri("code_challenge" -> challenge, "code_challenge_method" -> "plain")))
      noMethod <- app(Request[IO](Method.GET, authorizeUri("code_challenge" -> challenge)))
      badChallenge <- app(Request[IO](Method.GET, authorizeUri("code_challenge" -> "short", "code_challenge_method" -> "S256")))
      methodOnly <- app(Request[IO](Method.GET, authorizeUri("code_challenge_method" -> "S256")))
    } yield List(plain, noMethod, badChallenge, methodOnly).foreach { response =>
      response.status should be(Status.SeeOther)
      val location = locationOf(response)
      location.copy(query = Query.empty).renderString should be(redirectUri)
      location.query.params.get("error") should be(Some("invalid_request"))
      location.query.params.get("state") should be(Some("s1"))
    }).unsafeRunSync()
  }

  it should "keep the challenge in the register link, so the flow resumed after registering still uses PKCE" in {
    (for {
      app <- createApp
      opened <- app(Request[IO](Method.GET, authorizeUri(withChallenge: _*)))
      body <- opened.as[String]
    } yield {
      val href = "href=\"([^\"]+)\" data-testid=\"register-link\"".r
        .findFirstMatchIn(body).map(_.group(1)).getOrElse(fail("no register link"))
      val returnTo = Uri.unsafeFromString(Uri.unsafeFromString(href.replace("&amp;", "&")).query.params.getOrElse("return_to", fail("no return_to")))
      returnTo.query.params.get("code_challenge") should be(Some(challenge))
      returnTo.query.params.get("code_challenge_method") should be(Some("S256"))
    }).unsafeRunSync()
  }

  "POST /token" should "exchange a PKCE code with its code_verifier, with or without the client secret" in {
    (for {
      app <- createApp
      publicCode <- codeFor(app, withChallenge: _*)
      publicResult <- exchange(app, publicCode, "code_verifier" -> verifier)
      confidentialCode <- codeFor(app, withChallenge: _*)
      confidentialResult <- exchange(app, confidentialCode, "code_verifier" -> verifier, secret)
    } yield {
      publicResult should be((Status.Ok, None))
      confidentialResult should be((Status.Ok, None))
    }).unsafeRunSync()
  }

  it should "refuse a PKCE code with a wrong code_verifier or none, even from an authenticated client" in {
    (for {
      app <- createApp
      wrongCode <- codeFor(app, withChallenge: _*)
      wrong <- exchange(app, wrongCode, "code_verifier" -> otherVerifier, secret)
      missingCode <- codeFor(app, withChallenge: _*)
      missing <- exchange(app, missingCode, secret)
      // A failed attempt uses the code up, so the right verifier afterwards is too late.
      retry <- exchange(app, wrongCode, "code_verifier" -> verifier, secret)
    } yield {
      wrong._2 should be(Some("invalid_grant"))
      missing._2 should be(Some("invalid_grant"))
      retry._2 should be(Some("invalid_grant"))
    }).unsafeRunSync()
  }

  it should "refuse a code_verifier for a code issued without a code_challenge (a downgrade)" in {
    (for {
      app <- createApp
      code <- codeFor(app)
      result <- exchange(app, code, "code_verifier" -> verifier, secret)
    } yield result._2 should be(Some("invalid_grant"))).unsafeRunSync()
  }

  it should "refuse a code issued without PKCE when the client does not authenticate, and accept it when it does" in {
    (for {
      app <- createApp
      unauthenticatedCode <- codeFor(app)
      unauthenticated <- exchange(app, unauthenticatedCode)
      authenticatedCode <- codeFor(app)
      authenticated <- exchange(app, authenticatedCode, secret)
    } yield {
      unauthenticated._2 should be(Some("invalid_client"))
      authenticated should be((Status.Ok, None))
    }).unsafeRunSync()
  }

  "The consent flow" should "carry the challenge from /auth through the Portal to the code" in {
    (for {
      app <- createApp
      started <- app(Request[IO](Method.GET, authorizeUri((withChallenge ++ Seq("consent_request_id" -> "consent-request-1", "bank_id" -> "bank-1")): _*)))
      returnUri = Uri.unsafeFromString(locationOf(started).query.params.getOrElse("oidc_return_url", fail("no oidc_return_url")))
      challengeId = returnUri.query.params.getOrElse("challenge", fail("no challenge"))
      callback <- app(Request[IO](Method.GET, uri"/obp-oidc/consent-callback"
        .withQueryParam("challenge", challengeId).withQueryParam("consent_status", "ACCEPTED")
        .withQueryParam("consent_id", "consent-ok").withQueryParam("username", "alice123")))
      code = locationOf(callback).query.params.getOrElse("code", fail("no code"))
      withoutVerifier <- exchange(app, code, secret)
      secondStart <- app(Request[IO](Method.GET, authorizeUri((withChallenge ++ Seq("consent_request_id" -> "consent-request-1", "bank_id" -> "bank-1")): _*)))
      secondChallengeId = Uri.unsafeFromString(locationOf(secondStart).query.params.getOrElse("oidc_return_url", fail("no oidc_return_url")))
        .query.params.getOrElse("challenge", fail("no challenge"))
      secondCallback <- app(Request[IO](Method.GET, uri"/obp-oidc/consent-callback"
        .withQueryParam("challenge", secondChallengeId).withQueryParam("consent_status", "ACCEPTED")
        .withQueryParam("consent_id", "consent-ok").withQueryParam("username", "alice123")))
      secondCode = locationOf(secondCallback).query.params.getOrElse("code", fail("no code"))
      withVerifier <- exchange(app, secondCode, "code_verifier" -> verifier)
    } yield {
      withoutVerifier._2 should be(Some("invalid_grant"))
      withVerifier should be((Status.Ok, None))
    }).unsafeRunSync()
  }

  "FORCE_PKCE" should "refuse an authorization request without a code_challenge, even from a client with a secret" in {
    (for {
      app <- createApp(testConfig.copy(forcePkce = true))
      response <- app(Request[IO](Method.GET, authorizeUri()))
    } yield {
      response.status should be(Status.SeeOther)
      val location = locationOf(response)
      location.copy(query = Query.empty).renderString should be(redirectUri)
      location.query.params.get("error") should be(Some("invalid_request"))
    }).unsafeRunSync()
  }

  it should "still let a client that uses PKCE log in" in {
    (for {
      app <- createApp(testConfig.copy(forcePkce = true))
      code <- codeFor(app, withChallenge: _*)
      result <- exchange(app, code, "code_verifier" -> verifier, secret)
    } yield result should be((Status.Ok, None))).unsafeRunSync()
  }

  it should "refuse at /token a code issued without a code_challenge, such as one issued before it was switched on" in {
    (for {
      codeService <- CodeService(testConfig.copy(forcePkce = true))
      code <- codeService.generateCode(clientId, redirectUri, "alice123", "openid")
      result <- codeService.validateAndConsumeCode(code, clientId, redirectUri, codeVerifier = None, clientAuthenticated = true)
    } yield result.left.map(_.error) should be(Left("invalid_grant"))).unsafeRunSync()
  }
}
