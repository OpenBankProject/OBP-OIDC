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

package com.tesobe.oidc.auth

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/** Proof Key for Code Exchange (RFC 7636). The client sends a code_challenge to /auth and the matching
  * code_verifier to /token, so a code taken on its way back to the client is useless to anyone else.
  * Only the S256 method is accepted: plain would put the verifier itself in the browser's address bar.
  */
object Pkce {

  val S256 = "S256"

  /** BASE64URL(SHA-256(verifier)) without padding is always 43 characters. */
  private val S256Challenge = "^[A-Za-z0-9_-]{43}$".r

  /** 43 to 128 unreserved characters (RFC 7636 section 4.1). */
  private val Verifier = "^[A-Za-z0-9._~-]{43,128}$".r

  /** The code_challenge to keep with the request, None when the client does not use PKCE, or Left with
    * the error_description of an invalid_request. A missing method means plain (RFC 7636 section 4.3),
    * which is refused like any other method but S256. With `required` (FORCE_PKCE), no challenge is refused too.
    */
  def challengeOf(codeChallenge: Option[String], codeChallengeMethod: Option[String], required: Boolean): Either[String, Option[String]] =
    (codeChallenge.filter(_.nonEmpty), codeChallengeMethod.filter(_.nonEmpty)) match {
      case (None, None) if required => Left(s"code_challenge is required, with code_challenge_method $S256")
      case (None, None)    => Right(None)
      case (None, Some(_)) => Left("code_challenge_method was sent without a code_challenge")
      case (Some(_), method) if !method.contains(S256) =>
        Left(s"code_challenge_method must be $S256")
      case (Some(challenge), _) if S256Challenge.matches(challenge) => Right(Some(challenge))
      case (Some(_), _) => Left("code_challenge must be 43 base64url characters (SHA-256 of the code_verifier)")
    }

  /** Whether `verifier` is a well-formed code_verifier whose S256 challenge is `challenge`. */
  def verifies(verifier: String, challenge: String): Boolean =
    Verifier.matches(verifier) && {
      val digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII))
      val computed = Base64.getUrlEncoder.withoutPadding.encodeToString(digest)
      MessageDigest.isEqual(computed.getBytes(StandardCharsets.US_ASCII), challenge.getBytes(StandardCharsets.US_ASCII))
    }
}
