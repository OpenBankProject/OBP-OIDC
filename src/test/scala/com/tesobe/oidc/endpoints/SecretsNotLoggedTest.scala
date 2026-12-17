/*
 * Copyright (c) 2025 TESOBE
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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with OBP-OIDC.  If not, see <http://www.gnu.org/licenses/>.
 */

package com.tesobe.oidc.endpoints

import cats.effect.{IO, Ref}
import cats.effect.unsafe.implicits.global
import com.tesobe.oidc.auth.{CodeService, MockAuthService}
import com.tesobe.oidc.config.{DatabaseConfig, OidcConfig, ServerConfig}
import com.tesobe.oidc.models._
import com.tesobe.oidc.monitoring.LogCache
import com.tesobe.oidc.ratelimit.{InMemoryRateLimitService, RateLimitConfig}
import com.tesobe.oidc.stats.StatsService
import com.tesobe.oidc.tokens.JwtService
import org.http4s._
import org.http4s.implicits._
import org.http4s.server.Router
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import org.typelevel.ci.CIString

/** Client secrets, refresh tokens and authorization codes never reach the server's output,
  * which the log cache keeps and serves.
  */
class SecretsNotLoggedTest extends AnyFlatSpec with Matchers {

  private val redirectUri = "https://example.com/callback" // registered in MockAuthService

  private val testConfig = OidcConfig(
    issuer = "http://localhost:9000/obp-oidc",
    server = ServerConfig("localhost", 9000),
    database = DatabaseConfig("localhost", 5432, "test", "test", "test"),
    adminDatabase = DatabaseConfig("localhost", 5432, "test", "test_admin", "test_admin"),
    keyId = "test-key-1",
    tokenExpirationSeconds = 3600,
    codeExpirationSeconds = 600
  )

  private def createApp: IO[HttpApp[IO]] =
    for {
      authService <- IO(MockAuthService())
      codeService <- CodeService(testConfig)
      jwtService <- JwtService(testConfig)
      statsService <- StatsService()
      rateLimitService <- InMemoryRateLimitService(RateLimitConfig())
      consentChallengesRef <- Ref.of[IO, Map[String, ConsentChallenge]](Map.empty)
      pendingAuthorizationsRef <- Ref.of[IO, Map[String, PendingAuthorization]](Map.empty)
      authEndpoint = AuthEndpoint(authService, codeService, statsService, rateLimitService, testConfig, jwtService, consentChallengesRef, pendingAuthorizationsRef)
      tokenEndpoint = TokenEndpoint(authService, codeService, jwtService, testConfig, statsService)
    } yield Router("/" -> authEndpoint.routes, "/" -> tokenEndpoint.routes).orNotFound

  private def logged: String = LogCache.tail("all", None, None).map(_.message).mkString("\n")

  private def basic(id: String, secret: String): Header.Raw =
    Header.Raw(CIString("Authorization"), "Basic " + java.util.Base64.getEncoder.encodeToString(s"$id:$secret".getBytes("UTF-8")))

  "POST /obp-oidc/token" should "not log the client secret or refresh token it is sent" in {
    LogCache.install()
    LogCache.clear()
    val app = createApp.unsafeRunSync()
    val basicSecret = "basic-secret-7f3a91c2"
    val formSecret = "form-secret-5d8e20b4"
    val refreshToken = "refresh-token-c41b9e67"

    app(Request[IO](Method.POST, uri"/obp-oidc/token")
      .withEntity(UrlForm("grant_type" -> "refresh_token", "refresh_token" -> refreshToken, "client_id" -> "test-client"))
      .putHeaders(basic("test-client", basicSecret))).flatMap(_.as[String]).unsafeRunSync()
    app(Request[IO](Method.POST, uri"/obp-oidc/token")
      .withEntity(UrlForm("grant_type" -> "client_credentials", "client_id" -> "test-client", "client_secret" -> formSecret)))
      .flatMap(_.as[String]).unsafeRunSync()

    logged should include("Token endpoint called") // the cache did see the requests
    logged should not include basicSecret
    logged should not include java.util.Base64.getEncoder.encodeToString(s"test-client:$basicSecret".getBytes("UTF-8"))
    logged should not include formSecret
    logged should not include refreshToken
  }

  "POST /obp-oidc/auth" should "not log the authorization code it redirects with" in {
    LogCache.install()
    LogCache.clear()
    val app = createApp.unsafeRunSync()
    val opened = app(Request[IO](Method.GET, Seq("response_type" -> "code", "client_id" -> "test-client", "redirect_uri" -> redirectUri,
      "scope" -> "openid", "state" -> "s1").foldLeft(uri"/obp-oidc/auth")((uri, kv) => uri.withQueryParam(kv._1, kv._2)))).unsafeRunSync()
    val body = opened.as[String].unsafeRunSync()
    val authRequestId = "name=\"auth_request_id\" value=\"([^\"]+)\"".r
      .findFirstMatchIn(body).map(_.group(1)).getOrElse(fail("no auth_request_id in the login form"))
    val cookie = opened.cookies.find(_.name == s"obp_oidc_auth_$authRequestId").getOrElse(fail("no binding cookie"))

    val response = app(Request[IO](Method.POST, uri"/obp-oidc/auth")
      .withEntity(UrlForm("username" -> "alice123", "password" -> "secret123456", "provider" -> "obp-test", "auth_request_id" -> authRequestId))
      .addCookie(cookie.name, cookie.content)).unsafeRunSync()
    response.status should be(Status.SeeOther)
    val location = Uri.unsafeFromString(response.headers.get(CIString("Location")).map(_.head.value).getOrElse(fail("no redirect")))
    val code = location.query.params.getOrElse("code", fail("no code in the redirect"))

    // a logger line from the code-issuing path: proves the cache saw this request, and unlike a println
    // line it is captured however earlier suites left System.out and Console
    logged should include("Generated authorization code")
    logged should not include code
  }
}
