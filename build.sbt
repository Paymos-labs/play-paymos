val playVersion = "3.0.6"

ThisBuild / organization := "io.paymos"
ThisBuild / organizationName := "Paymos Labs"
ThisBuild / organizationHomepage := Some(url("https://paymos.io"))
ThisBuild / version := "1.0.0"
ThisBuild / scalaVersion := "3.3.4"
ThisBuild / crossScalaVersions := Seq("3.3.4")
ThisBuild / homepage := Some(url("https://github.com/Paymos-labs/play-paymos"))
ThisBuild / licenses := Seq("MIT" -> url("https://opensource.org/licenses/MIT"))
ThisBuild / scmInfo := Some(
  ScmInfo(
    url("https://github.com/Paymos-labs/play-paymos"),
    "scm:git:git@github.com:Paymos-labs/play-paymos.git"
  )
)
ThisBuild / developers := List(
  Developer(
    id = "paymos-dev",
    name = "Alex Volkov",
    email = "alex@paymos.io",
    url = url("https://paymos.io")
  )
)

lazy val root = (project in file("."))
  .settings(
    name := "play-paymos",
    description := "Official Paymos Merchant API v1 request signing, RFC 9457 Problem Details, Hosted Checkout URL validation, and constant-time X-Webhook-Signature verification module for Play Framework 3.0 (Scala 3).",
    scalacOptions ++= Seq(
      "-deprecation",
      "-feature",
      "-unchecked",
      "-Wunused:all",
      "-Werror"
    ),
    libraryDependencies ++= Seq(
      "org.playframework" %% "play" % playVersion % Provided,
      "org.playframework" %% "play-test" % playVersion % Test,
      "org.playframework" %% "play-guice" % playVersion % Test,
      "org.scalameta" %% "munit" % "1.0.2" % Test
    ),
    testFrameworks += new TestFramework("munit.Framework")
  )
