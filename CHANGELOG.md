# Changelog

## 0.1.0 (2026-12-28)


### Features

* accept signed workflow_job webhooks and decide capture by runner ([#1](https://github.com/Depthmark/ci-logbook/issues/1)) ([6f014e8](https://github.com/Depthmark/ci-logbook/commit/6f014e84df3ff868faa82cd01f7406dfb09932f9f55e9720d890ccf133fb6c2d))
* add a check of the license of the imported modules ([#5](https://github.com/Depthmark/ci-logbook/issues/5)) ([21f5bb0](https://github.com/Depthmark/ci-logbook/commit/21f5bb0df9302f25df094e63181b77a2b1a5587c2874e96e6d8ba2531e11b4e7))
* add a Grafana dashboard to the chart ([#13](https://github.com/Depthmark/ci-logbook/issues/13)) ([f40a072](https://github.com/Depthmark/ci-logbook/commit/f40a0721b82f494b317da37fed8ace75dc570ab9275e92971a5e73c07fdd019a))
* add alerts on the secret detection ([#11](https://github.com/Depthmark/ci-logbook/issues/11)) ([3b28d06](https://github.com/Depthmark/ci-logbook/commit/3b28d06fad7f47436ae8ee07f057e8e12e8f11aec8f63761abdf8abd646d8f81))
* add scanner on the workflow log ([#9](https://github.com/Depthmark/ci-logbook/issues/9)) ([1b0c21d](https://github.com/Depthmark/ci-logbook/commit/1b0c21da01785b2c6d23014425a14306e8584ac175f551057ac84109c77ff807))
* add scanners to the helm chart ([#15](https://github.com/Depthmark/ci-logbook/issues/15)) ([ef447f8](https://github.com/Depthmark/ci-logbook/commit/ef447f8d41ecf0a25a90a0fbbfb590e5f2c063b0c0072987797bc3298383c347))
* add the helm chart ([#6](https://github.com/Depthmark/ci-logbook/issues/6)) ([980aaa7](https://github.com/Depthmark/ci-logbook/commit/980aaa78fa628b9418e61dad035814450723098d61421241fa812fb36c39ea79))
* follow each job by one trace ID in the logs ([#12](https://github.com/Depthmark/ci-logbook/issues/12)) ([0ad62bb](https://github.com/Depthmark/ci-logbook/commit/0ad62bb4dc4a6ce32bfbca257753206725c138b81a648b12ac4129c4fbe4c322))
* get installation tokens through go-ghkit or github-sts ([#4](https://github.com/Depthmark/ci-logbook/issues/4)) ([e626381](https://github.com/Depthmark/ci-logbook/commit/e6263816110e50f91056f92a1ad67d08cc31f6ac63ead0475d5be13ca3e6ca86))
* measure each scan ([#16](https://github.com/Depthmark/ci-logbook/issues/16)) ([845fb97](https://github.com/Depthmark/ci-logbook/commit/845fb9798d49dd189ef889caada3fa60b2963d9ca7f4b2fdea1fd56b14ed2f1e))
* store selected job logs once through a filesystem sink ([#8](https://github.com/Depthmark/ci-logbook/issues/8)) ([9f1267c](https://github.com/Depthmark/ci-logbook/commit/9f1267ca1b3789f677d9d06cd21be1d4fd0ad53fa3035b7c4ebc3de1ea890f31))
* trace each job from its delivery to its scans ([#14](https://github.com/Depthmark/ci-logbook/issues/14)) ([d732dc2](https://github.com/Depthmark/ci-logbook/commit/d732dc26bf4e5a5b53d05d5d7ccc73ddd46970b8e3e9b8ac2fe7e0896ae807cb))


### Bug Fixes

* log fail attempts in the logs ([#17](https://github.com/Depthmark/ci-logbook/issues/17)) ([01e1502](https://github.com/Depthmark/ci-logbook/commit/01e15027db165ef0ba0a70a8d9a279aad340ec1cdc917c77dd7b6400bb7d8cac))
* show github-sts unused tokens and revoke GitHub's after use ([#18](https://github.com/Depthmark/ci-logbook/issues/18)) ([5566501](https://github.com/Depthmark/ci-logbook/commit/5566501d84c4e0607b3916ebce6fdb38697dd4264f42ac15f4439003d646b3df))
