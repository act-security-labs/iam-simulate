## [0.1.220](https://github.com/act-security-labs/iam-simulate/compare/v0.1.219...v0.1.220) (2027-01-02)

## [0.1.219](https://github.com/act-security-labs/iam-simulate/compare/v0.1.218...v0.1.219) (2026-12-26)

## [0.1.218](https://github.com/act-security-labs/iam-simulate/compare/v0.1.217...v0.1.218) (2026-12-23)


### Bug Fixes

* correct mixed role and session principal conditions ([#245](https://github.com/act-security-labs/iam-simulate/issues/245)) ([7e6a42a](https://github.com/act-security-labs/iam-simulate/commit/7e6a42a8454d06653a87ac892aac66fdaab0f9fd))

## [0.1.217](https://github.com/act-security-labs/iam-simulate/compare/v0.1.216...v0.1.217) (2026-12-19)

## [0.1.216](https://github.com/act-security-labs/iam-simulate/compare/v0.1.215...v0.1.216) (2026-12-16)


### Bug Fixes

* classify resource tag context support ([#241](https://github.com/act-security-labs/iam-simulate/issues/241)) ([6f29dee](https://github.com/act-security-labs/iam-simulate/commit/6f29dee03fc2dcf71cf7ef9a879b744314f142b4))

## [0.1.215](https://github.com/act-security-labs/iam-simulate/compare/v0.1.214...v0.1.215) (2026-12-12)

## [0.1.214](https://github.com/act-security-labs/iam-simulate/compare/v0.1.213...v0.1.214) (2026-12-05)

## [0.1.213](https://github.com/act-security-labs/iam-simulate/compare/v0.1.212...v0.1.213) (2026-12-03)


### Bug Fixes

* scope deny-derived wildcard candidates ([#238](https://github.com/act-security-labs/iam-simulate/issues/238)) ([a2060f2](https://github.com/act-security-labs/iam-simulate/commit/a2060f28bda60ee8296e80cdd76952582bd9da37))

## [0.1.212](https://github.com/act-security-labs/iam-simulate/compare/v0.1.211...v0.1.212) (2026-12-02)


### Features

* report a missing resource policy as a NotApplicable resource denial ([#227](https://github.com/act-security-labs/iam-simulate/issues/227)) ([8e1525c](https://github.com/act-security-labs/iam-simulate/commit/8e1525cb5de1887cb5505743cb1b681efa0b4357)), closes [#233](https://github.com/act-security-labs/iam-simulate/issues/233)

## [0.1.211](https://github.com/act-security-labs/iam-simulate/compare/v0.1.210...v0.1.211) (2026-11-28)

## [0.1.210](https://github.com/act-security-labs/iam-simulate/compare/v0.1.209...v0.1.210) (2026-11-26)


### Bug Fixes

* correct OAI S3 guardrail attribution ([#233](https://github.com/act-security-labs/iam-simulate/issues/233)) ([53c4446](https://github.com/act-security-labs/iam-simulate/commit/53c444628be2119dfad604964a08b78760058050))

## [0.1.209](https://github.com/act-security-labs/iam-simulate/compare/v0.1.208...v0.1.209) (2026-11-24)


### Bug Fixes

* avoid guardrail attribution for managed KMS aliases ([#232](https://github.com/act-security-labs/iam-simulate/issues/232)) ([08adae9](https://github.com/act-security-labs/iam-simulate/commit/08adae9951ee440cee58eb2de18ee0a08a63f8da))

## [0.1.208](https://github.com/act-security-labs/iam-simulate/compare/v0.1.207...v0.1.208) (2026-11-21)

## [0.1.207](https://github.com/act-security-labs/iam-simulate/compare/v0.1.206...v0.1.207) (2026-11-14)


### Bug Fixes

* clear policy blockers for IAM service denials ([#226](https://github.com/act-security-labs/iam-simulate/issues/226)) ([6c15daa](https://github.com/act-security-labs/iam-simulate/commit/6c15daa3070269a46dda55e521a267ea3828e078))

## [0.1.206](https://github.com/act-security-labs/iam-simulate/compare/v0.1.205...v0.1.206) (2026-11-14)

## [0.1.205](https://github.com/act-security-labs/iam-simulate/compare/v0.1.204...v0.1.205) (2026-11-13)


### Bug Fixes

* treat context keys an action cannot carry as absent in Discovery mode ([#223](https://github.com/act-security-labs/iam-simulate/issues/223)) ([c9d43aa](https://github.com/act-security-labs/iam-simulate/commit/c9d43aac5186ebaf3fc602f4419d4391857f60c2))

## [0.1.204](https://github.com/act-security-labs/iam-simulate/compare/v0.1.203...v0.1.204) (2026-11-12)


### Bug Fixes

* align Lambda wildcard detection ([#224](https://github.com/act-security-labs/iam-simulate/issues/224)) ([6df8bdb](https://github.com/act-security-labs/iam-simulate/commit/6df8bdb703a6842b22689c85fa93b132ddfc7313))

## [0.1.203](https://github.com/act-security-labs/iam-simulate/compare/v0.1.202...v0.1.203) (2026-11-12)


### Features

* model CloudFront origin access identities ([#221](https://github.com/act-security-labs/iam-simulate/issues/221)) ([9441ad9](https://github.com/act-security-labs/iam-simulate/commit/9441ad9995ba786735ca5d338c2f702f15a2163c)), closes [#222](https://github.com/act-security-labs/iam-simulate/issues/222)

## [0.1.202](https://github.com/act-security-labs/iam-simulate/compare/v0.1.201...v0.1.202) (2026-11-11)


### Bug Fixes

* classify qualified Lambda resource types ([#222](https://github.com/act-security-labs/iam-simulate/issues/222)) ([f0da96d](https://github.com/act-security-labs/iam-simulate/commit/f0da96d68200e7d997da08f347c5196aad75c4ae))

## [0.1.201](https://github.com/act-security-labs/iam-simulate/compare/v0.1.200...v0.1.201) (2026-11-09)


### Bug Fixes

* stagger dependency update schedule ([#220](https://github.com/act-security-labs/iam-simulate/issues/220)) ([08fcee1](https://github.com/act-security-labs/iam-simulate/commit/08fcee1cee80a93e0b3570dfdd5c89a481471d95))

## [0.1.200](https://github.com/act-security-labs/iam-simulate/compare/v0.1.199...v0.1.200) (2026-11-08)

## [0.1.199](https://github.com/act-security-labs/iam-simulate/compare/v0.1.198...v0.1.199) (2026-11-03)


### Bug Fixes

* expand short identity deny ARNs in wildcard simulations ([#218](https://github.com/act-security-labs/iam-simulate/issues/218)) ([1ae2ee5](https://github.com/act-security-labs/iam-simulate/commit/1ae2ee5b12892850258b63ed674e02268da104d6))

## [0.1.198](https://github.com/act-security-labs/iam-simulate/compare/v0.1.197...v0.1.198) (2026-11-03)


### Bug Fixes

* align context key identity with IAM ([#217](https://github.com/act-security-labs/iam-simulate/issues/217)) ([05d7915](https://github.com/act-security-labs/iam-simulate/commit/05d7915f8a635785adcd19208c51512c1a4f1911))

## [0.1.197](https://github.com/act-security-labs/iam-simulate/compare/v0.1.196...v0.1.197) (2026-11-02)


### Features

* standardize case-insensitive comparisons ([#216](https://github.com/act-security-labs/iam-simulate/issues/216)) ([929db69](https://github.com/act-security-labs/iam-simulate/commit/929db69f44f6afe8bd836b09929e5007c5c7a03b))

## [0.1.196](https://github.com/act-security-labs/iam-simulate/compare/v0.1.195...v0.1.196) (2026-11-01)


### Bug Fixes

* support global Bedrock foundation model resources ([#214](https://github.com/act-security-labs/iam-simulate/issues/214)) ([5ea4bf2](https://github.com/act-security-labs/iam-simulate/commit/5ea4bf214d8b60aa2ea0b30592cd3234f476ff81))

## [0.1.195](https://github.com/act-security-labs/iam-simulate/compare/v0.1.194...v0.1.195) (2026-11-01)


### Features

* include denied wildcard resource patterns ([#215](https://github.com/act-security-labs/iam-simulate/issues/215)) ([70a295c](https://github.com/act-security-labs/iam-simulate/commit/70a295cac5498fdda84a97e92f16a2e2dbd1ce7c))

## [0.1.194](https://github.com/act-security-labs/iam-simulate/compare/v0.1.193...v0.1.194) (2026-10-31)

## [0.1.193](https://github.com/act-security-labs/iam-simulate/compare/v0.1.192...v0.1.193) (2026-10-31)

## [0.1.192](https://github.com/act-security-labs/iam-simulate/compare/v0.1.191...v0.1.192) (2026-10-30)


### Bug Fixes

* align ignore-case string matching with IAM ([#211](https://github.com/act-security-labs/iam-simulate/issues/211)) ([f2344b2](https://github.com/act-security-labs/iam-simulate/commit/f2344b23552cdea60606c5c10000b3765daf090d))

## [0.1.191](https://github.com/act-security-labs/iam-simulate/compare/v0.1.190...v0.1.191) (2026-10-28)


### Features

* deny anonymous blocked actions ([#210](https://github.com/act-security-labs/iam-simulate/issues/210)) ([7690b05](https://github.com/act-security-labs/iam-simulate/commit/7690b054fe8ab04a2b0acc957b56da532e734a54))

## [0.1.190](https://github.com/act-security-labs/iam-simulate/compare/v0.1.189...v0.1.190) (2026-10-24)

## [0.1.189](https://github.com/act-security-labs/iam-simulate/compare/v0.1.188...v0.1.189) (2026-10-24)


### Features

* support root principals ([#208](https://github.com/act-security-labs/iam-simulate/issues/208)) ([2d21d93](https://github.com/act-security-labs/iam-simulate/commit/2d21d93b2b22b8a7853b501893fdf3cb2f30d9f4))

## [0.1.188](https://github.com/act-security-labs/iam-simulate/compare/v0.1.187...v0.1.188) (2026-10-21)


### Bug Fixes

* decide sts:GetSessionToken by caller kind and resolve placeholder-variable condition keys ([#206](https://github.com/act-security-labs/iam-simulate/issues/206)) ([6a5018f](https://github.com/act-security-labs/iam-simulate/commit/6a5018f7e82a2a61432828e230a46f78939dc5ee))

## [0.1.187](https://github.com/act-security-labs/iam-simulate/compare/v0.1.186...v0.1.187) (2026-10-21)


### Bug Fixes

* run PR checks safely for fork contributions ([#207](https://github.com/act-security-labs/iam-simulate/issues/207)) ([0d94a80](https://github.com/act-security-labs/iam-simulate/commit/0d94a805957edd45786d7c60c0057f0fc8c29304))

## [0.1.186](https://github.com/act-security-labs/iam-simulate/compare/v0.1.185...v0.1.186) (2026-10-19)


### Features

* deny anonymous requests to authenticated STS actions ([#205](https://github.com/act-security-labs/iam-simulate/issues/205)) ([ea84651](https://github.com/act-security-labs/iam-simulate/commit/ea8465141c31230d48a686874735159a7208b3ad))

## [0.1.185](https://github.com/act-security-labs/iam-simulate/compare/v0.1.184...v0.1.185) (2026-10-17)

## [0.1.184](https://github.com/act-security-labs/iam-simulate/compare/v0.1.183...v0.1.184) (2026-10-10)

## [0.1.183](https://github.com/act-security-labs/iam-simulate/compare/v0.1.182...v0.1.183) (2026-10-06)


### Bug Fixes

* mark service principal policy layers applicable ([#202](https://github.com/act-security-labs/iam-simulate/issues/202)) ([c0d2f9b](https://github.com/act-security-labs/iam-simulate/commit/c0d2f9bb09611f5e16b526e5abcd53705e5773dd))

## [0.1.182](https://github.com/act-security-labs/iam-simulate/compare/v0.1.181...v0.1.182) (2026-10-03)

## [0.1.181](https://github.com/act-security-labs/iam-simulate/compare/v0.1.180...v0.1.181) (2026-09-26)

## [0.1.180](https://github.com/act-security-labs/iam-simulate/compare/v0.1.179...v0.1.180) (2026-09-22)


### Bug Fixes

* classify PrincipalArn string conditions for S3 BPA ([5484eb2](https://github.com/act-security-labs/iam-simulate/commit/5484eb2213531aaa5ae4bde13def108c4356235e))

## [0.1.179](https://github.com/act-security-labs/iam-simulate/compare/v0.1.178...v0.1.179) (2026-09-19)

## [0.1.178](https://github.com/act-security-labs/iam-simulate/compare/v0.1.177...v0.1.178) (2026-09-19)


### Bug Fixes

* use updated dependency updater action ([dc9d496](https://github.com/act-security-labs/iam-simulate/commit/dc9d4963c8fed054500489114f69061a0ee2cd31))

## [0.1.177](https://github.com/act-security-labs/iam-simulate/compare/v0.1.176...v0.1.177) (2026-09-10)


### Bug Fixes

* preserve mixed principal authorization paths ([9de852c](https://github.com/act-security-labs/iam-simulate/commit/9de852c884327d7d0a700129a4d2ba8753f26f64))

## [0.1.176](https://github.com/act-security-labs/iam-simulate/compare/v0.1.175...v0.1.176) (2026-09-09)


### Bug Fixes

* retain request-scoped wildcard discovery conditions ([65af98a](https://github.com/act-security-labs/iam-simulate/commit/65af98a13dde30710a73546cd3f1369ef3514dff))

## [0.1.175](https://github.com/act-security-labs/iam-simulate/compare/v0.1.174...v0.1.175) (2026-09-07)


### Bug Fixes

* report unknown-presence discovery conditions ([f2aab0d](https://github.com/act-security-labs/iam-simulate/commit/f2aab0d70958f1dc9bf357217f60c0ceb5e71ee1))

## [0.1.174](https://github.com/act-security-labs/iam-simulate/compare/v0.1.173...v0.1.174) (2026-09-01)


### Features

* Move to actsecurity ([7d64f6d](https://github.com/act-security-labs/iam-simulate/commit/7d64f6df40252c410cc48b790b04f655e78eaa06))

## [0.1.173](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.172...v0.1.173) (2026-08-29)

## [0.1.172](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.171...v0.1.172) (2026-08-22)

## [0.1.171](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.170...v0.1.171) (2026-08-15)

## [0.1.170](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.169...v0.1.170) (2026-08-14)


### Bug Fixes

* handle KMS alias authorization ([08f002a](https://github.com/cloud-copilot/iam-simulate/commit/08f002aaa537f13a524f48127cfbbb5f3999c810))

## [0.1.169](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.168...v0.1.169) (2026-08-11)


### Bug Fixes

* report unknown-value conditions in discovery ([3cfdef0](https://github.com/cloud-copilot/iam-simulate/commit/3cfdef010074ca87c08d905df72bccc74de46295))

## [0.1.168](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.167...v0.1.168) (2026-08-08)


### Bug Fixes

* report discovery missing-key allow conditions ([2fb98bc](https://github.com/cloud-copilot/iam-simulate/commit/2fb98bc2b9bcee823d2ab95caac6edb7cf133b8a))

## [0.1.167](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.166...v0.1.167) (2026-08-08)

## [0.1.166](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.165...v0.1.166) (2026-08-05)


### Bug Fixes

* use iam-utils resource type reducer ([d6ff1a3](https://github.com/cloud-copilot/iam-simulate/commit/d6ff1a35ea07e0f46b0affcdd5c4354385d39c0b))

## [0.1.165](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.164...v0.1.165) (2026-08-05)


### Bug Fixes

* resolve sub-resource arns to specific resource type ([2805eed](https://github.com/cloud-copilot/iam-simulate/commit/2805eedc470a89b70c5ac71cb16c5940a0d512c4))

## [0.1.164](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.163...v0.1.164) (2026-08-01)

## [0.1.163](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.162...v0.1.163) (2026-07-29)


### Features

* add discovery allowed condition expressions ([ce3003b](https://github.com/cloud-copilot/iam-simulate/commit/ce3003be75d75917b35ccdb7397444d558574798))

## [0.1.162](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.161...v0.1.162) (2026-07-29)


### Bug Fixes

* guard missing resource condition keys ([2b3201e](https://github.com/cloud-copilot/iam-simulate/commit/2b3201e71f5513bf0cae1b548181fb79c2e1a11f))

## [0.1.161](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.160...v0.1.161) (2026-07-24)


### Bug Fixes

* handle boundary implicit deny in resource pattern mode ([b211304](https://github.com/cloud-copilot/iam-simulate/commit/b211304224c2a1d1f2d59abcf7a5fa0843e0ddb3))

## [0.1.160](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.159...v0.1.160) (2026-07-22)


### Bug Fixes

* include resource type condition keys ([b987a51](https://github.com/cloud-copilot/iam-simulate/commit/b987a5197949c80601255c4f0393b9b7c2df4218))

## [0.1.159](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.158...v0.1.159) (2026-07-22)


### Bug Fixes

* resolve cross-prefix condition keys ([e8edfdc](https://github.com/cloud-copilot/iam-simulate/commit/e8edfdce8ac5fc6b4b2839905968b2d5f55b1283))

## [0.1.158](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.157...v0.1.158) (2026-07-22)


### Bug Fixes

* escape IAM string regex metacharacters ([672f85f](https://github.com/cloud-copilot/iam-simulate/commit/672f85fbffc7efe33c8649229a138e7161dc2214))

## [0.1.157](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.156...v0.1.157) (2026-07-20)


### Features

* add S3 Block Public Access support ([0c53350](https://github.com/cloud-copilot/iam-simulate/commit/0c5335064bcac424a97a6c7bcede5d3f5ac3338c))

## [0.1.156](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.155...v0.1.156) (2026-07-18)

## [0.1.155](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.154...v0.1.155) (2026-07-17)


### Features

* add anonymous request support ([9fdeee1](https://github.com/cloud-copilot/iam-simulate/commit/9fdeee1fcbb2c1097d1195d1d6fabb802ed9bf01))

## [0.1.154](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.153...v0.1.154) (2026-07-11)

## [0.1.153](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.152...v0.1.153) (2026-07-06)


### Bug Fixes

* evaluate scp notresource resource org conditions ([96e5ec7](https://github.com/cloud-copilot/iam-simulate/commit/96e5ec7ebb76cd52a77ace18e41a968ce81ea8bc))

## [0.1.152](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.151...v0.1.152) (2026-07-04)

## [0.1.151](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.150...v0.1.151) (2026-06-30)


### Bug Fixes

* match pathed role requests to session principals ([ddfedf2](https://github.com/cloud-copilot/iam-simulate/commit/ddfedf2870238becd3602350638714eb3c47bb02))

## [0.1.150](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.149...v0.1.150) (2026-06-27)


### Bug Fixes

* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))
* GuardDog version in PR check ([5d68ccb](https://github.com/cloud-copilot/iam-simulate/commit/5d68ccb90533895769313e6cf06d27df91755780))
* match pathed role principals to role sessions ([f9c528d](https://github.com/cloud-copilot/iam-simulate/commit/f9c528dd918586da81eb2770bf8fb6d84cb33156))
* Pin guarddog version ([4bf6cf4](https://github.com/cloud-copilot/iam-simulate/commit/4bf6cf466d6ff6f0e6bd54f5923aea6f1bda49e1))
* reconnect v0.1.149 release tag ([0c1ffb0](https://github.com/cloud-copilot/iam-simulate/commit/0c1ffb05a29336ec5d3d1d557ad43f27fba47e65))
* update dependency action reference ([347a67d](https://github.com/cloud-copilot/iam-simulate/commit/347a67dda3fe22827f95359250db2cddb7b050f0))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-27)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))
* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))
* GuardDog version in PR check ([5d68ccb](https://github.com/cloud-copilot/iam-simulate/commit/5d68ccb90533895769313e6cf06d27df91755780))
* match pathed role principals to role sessions ([f9c528d](https://github.com/cloud-copilot/iam-simulate/commit/f9c528dd918586da81eb2770bf8fb6d84cb33156))
* Pin guarddog version ([4bf6cf4](https://github.com/cloud-copilot/iam-simulate/commit/4bf6cf466d6ff6f0e6bd54f5923aea6f1bda49e1))
* update dependency action reference ([347a67d](https://github.com/cloud-copilot/iam-simulate/commit/347a67dda3fe22827f95359250db2cddb7b050f0))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-23)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))
* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))
* GuardDog version in PR check ([5d68ccb](https://github.com/cloud-copilot/iam-simulate/commit/5d68ccb90533895769313e6cf06d27df91755780))
* match pathed role principals to role sessions ([f9c528d](https://github.com/cloud-copilot/iam-simulate/commit/f9c528dd918586da81eb2770bf8fb6d84cb33156))
* Pin guarddog version ([4bf6cf4](https://github.com/cloud-copilot/iam-simulate/commit/4bf6cf466d6ff6f0e6bd54f5923aea6f1bda49e1))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-23)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))
* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))
* GuardDog version in PR check ([5d68ccb](https://github.com/cloud-copilot/iam-simulate/commit/5d68ccb90533895769313e6cf06d27df91755780))
* match pathed role principals to role sessions ([f9c528d](https://github.com/cloud-copilot/iam-simulate/commit/f9c528dd918586da81eb2770bf8fb6d84cb33156))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-23)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))
* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))
* GuardDog version in PR check ([5d68ccb](https://github.com/cloud-copilot/iam-simulate/commit/5d68ccb90533895769313e6cf06d27df91755780))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-23)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))
* Fix guarddog PR check ([757e70d](https://github.com/cloud-copilot/iam-simulate/commit/757e70d71eeb0b0138ade4072d912bb2e4735c6d))

## [0.1.149](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.148...v0.1.149) (2026-06-22)


### Bug Fixes

* add discovery context key constraints ([9fe24a6](https://github.com/cloud-copilot/iam-simulate/commit/9fe24a624111def55854c22c26c8f5899f8b44a2))

## [0.1.148](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.147...v0.1.148) (2026-06-20)

## [0.1.147](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.146...v0.1.147) (2026-06-15)


### Bug Fixes

* handle wildcard resource intersections ([52030b6](https://github.com/cloud-copilot/iam-simulate/commit/52030b6fa95010da3b0cc78663de7ddff5a8a317))

## [0.1.146](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.145...v0.1.146) (2026-06-13)

## [0.1.145](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.144...v0.1.145) (2026-06-06)

## [0.1.144](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.143...v0.1.144) (2026-05-30)

## [0.1.143](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.142...v0.1.143) (2026-05-16)

## [0.1.142](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.141...v0.1.142) (2026-05-12)


### Bug Fixes

* escape resource overlap regex patterns ([1cb684b](https://github.com/cloud-copilot/iam-simulate/commit/1cb684b26c9608c47c6272d50b9a5c16757890c3))

## [0.1.141](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.140...v0.1.141) (2026-05-10)

## [0.1.140](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.139...v0.1.140) (2026-05-10)

## [0.1.139](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.138...v0.1.139) (2026-05-07)


### Bug Fixes

* Including NumericLessThanEquals and correcting inverted behavior in NumericGreaterThan and NumericGreaterThanEquals. ([39fdea8](https://github.com/cloud-copilot/iam-simulate/commit/39fdea870c42a64201eea36c033b9f8c6732bf97))

## [0.1.138](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.137...v0.1.138) (2026-05-03)

## [0.1.137](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.136...v0.1.137) (2026-04-26)

## [0.1.136](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.135...v0.1.136) (2026-04-23)


### Bug Fixes

* Support resource policies with no Principal or NotPrincipal element ([0981ef8](https://github.com/cloud-copilot/iam-simulate/commit/0981ef80d4125864c09dc4bfe7f68214332934b2))

## [0.1.135](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.134...v0.1.135) (2026-04-22)


### Features

* Leverage ValidatedPolicy in simulation to avoid re-running validation on policies that are already validated. ([3ddf33a](https://github.com/cloud-copilot/iam-simulate/commit/3ddf33a8fbcf0b191d914d83d73c1659eaa39c6e))

## [0.1.134](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.133...v0.1.134) (2026-04-16)


### Bug Fixes

* Correctly handle whitepace in Action/NotAction strings ([ad60903](https://github.com/cloud-copilot/iam-simulate/commit/ad60903da4d28c4964304a6947d664ef2013cbf1))

## [0.1.133](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.132...v0.1.133) (2026-04-16)

## [0.1.132](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.131...v0.1.132) (2026-04-11)

## [0.1.131](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.130...v0.1.131) (2026-04-07)


### Bug Fixes

* Correctly interpret partial ARNs ([116c679](https://github.com/cloud-copilot/iam-simulate/commit/116c67915e9fc496025cd79d6d5beb26e730f8be))

## [0.1.130](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.129...v0.1.130) (2026-04-04)

## [0.1.129](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.128...v0.1.129) (2026-03-28)

## [0.1.128](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.127...v0.1.128) (2026-03-22)


### Bug Fixes

* Fix wildcard resource ARNs are required for wildcard only actions ([6a43074](https://github.com/cloud-copilot/iam-simulate/commit/6a430740ac1fcc63905024cd8496e021336d871d))

## [0.1.127](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.126...v0.1.127) (2026-03-22)

## [0.1.126](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.125...v0.1.126) (2026-03-20)

## [0.1.125](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.124...v0.1.125) (2026-03-09)

## [0.1.124](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.123...v0.1.124) (2026-03-09)

## [0.1.123](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.122...v0.1.123) (2026-03-07)

## [0.1.122](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.121...v0.1.122) (2026-03-04)


### Bug Fixes

* Allow commas in action strings because AWS does ([23506cb](https://github.com/cloud-copilot/iam-simulate/commit/23506cb856f8dfad1a7971c9ab9387a74fff493e))

## [0.1.121](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.120...v0.1.121) (2026-03-04)


### Features

* Only return error collections that are populated ([906d9ea](https://github.com/cloud-copilot/iam-simulate/commit/906d9ea10d6ba137eab30f1aef7ff5c614be093a))

## [0.1.120](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.119...v0.1.120) (2026-03-04)


### Bug Fixes

* When a resource policy allows a wildcard principal in the same account; ignore implicit deny from a permission boundary ([ffa61a5](https://github.com/cloud-copilot/iam-simulate/commit/ffa61a5c5cd02ba1a3220c47b7ea9892bb3321ed))

## [0.1.119](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.118...v0.1.119) (2026-03-03)

## [0.1.118](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.117...v0.1.118) (2026-03-03)


### Features

* Include grant details for all policy types ([32b1903](https://github.com/cloud-copilot/iam-simulate/commit/32b1903a5e2a6f387ed2883601180286d0532ac6))

## [0.1.117](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.116...v0.1.117) (2026-03-03)


### Features

* Update new service specific OIDC Keys ([f4771fb](https://github.com/cloud-copilot/iam-simulate/commit/f4771fbdeccd4c2334643387a473ec3540da4460))

## [0.1.116](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.115...v0.1.116) (2026-03-02)

## [0.1.115](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.114...v0.1.115) (2026-02-25)

## [0.1.114](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.113...v0.1.114) (2026-02-25)


### Bug Fixes

* Don't return resource type for wildcard only actions ([05e0394](https://github.com/cloud-copilot/iam-simulate/commit/05e039439d87d7ee227fd4e0b28c038c41c87fd6))

## [0.1.113](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.112...v0.1.113) (2026-02-24)


### Features

* Add resource type to single resource simulation result ([238473b](https://github.com/cloud-copilot/iam-simulate/commit/238473b40cd726decdc5989d2d9818003016568f))

## [0.1.112](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.111...v0.1.112) (2026-02-24)

## [0.1.111](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.110...v0.1.111) (2026-02-24)

## [0.1.110](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.109...v0.1.110) (2026-02-24)


### Features

* Allow getting grant details from an analysis ([64eaae2](https://github.com/cloud-copilot/iam-simulate/commit/64eaae25750356706b32b0487464adecf16484c4))

## [0.1.109](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.108...v0.1.109) (2026-02-23)

## [0.1.108](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.107...v0.1.108) (2026-02-23)


### Features

* Determine if access would be granted if not blocked by guardrails. If access is granted in core policies but blocked by guardrails, report those guardrails. ([57a8894](https://github.com/cloud-copilot/iam-simulate/commit/57a88943d6d0d7a96cfaf22a172106c9c8538a79))

## [0.1.107](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.106...v0.1.107) (2026-02-23)

## [0.1.106](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.105...v0.1.106) (2026-02-22)

## [0.1.105](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.104...v0.1.105) (2026-02-21)

## [0.1.104](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.103...v0.1.104) (2026-02-20)


### Features

* Add the ability to simulate patterns and find possible matches. ([748f549](https://github.com/cloud-copilot/iam-simulate/commit/748f549dae926974f6342949b357e654d33dc6f1))

## [0.1.103](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.102...v0.1.103) (2026-02-14)

## [0.1.102](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.101...v0.1.102) (2026-01-19)

## [0.1.101](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.100...v0.1.101) (2026-01-11)

## [0.1.100](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.99...v0.1.100) (2026-01-04)


### Features

* Add analysis for why a request is denied ([a08d0bf](https://github.com/cloud-copilot/iam-simulate/commit/a08d0bf13799dec417e56a7761148fe63c62eedf))

## [0.1.99](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.98...v0.1.99) (2026-01-03)

## [0.1.98](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.97...v0.1.98) (2025-12-27)

## [0.1.97](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.96...v0.1.97) (2025-12-23)


### Features

* Validate if session policies are allowed based on the principal type ([6d0da09](https://github.com/cloud-copilot/iam-simulate/commit/6d0da093acf251de9af134d87f48a176fe08e815))

## [0.1.96](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.95...v0.1.96) (2025-12-22)


### Features

* Support session policies in simulation engine ([224f372](https://github.com/cloud-copilot/iam-simulate/commit/224f37233ea974ebf1086dfa139c461e7ff32ffd))

## [0.1.95](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.94...v0.1.95) (2025-12-20)

## [0.1.94](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.93...v0.1.94) (2025-12-13)

## [0.1.93](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.92...v0.1.93) (2025-12-06)

## [0.1.92](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.91...v0.1.92) (2025-12-04)


### Features

* Allow patterns for strict context keys ([9849f49](https://github.com/cloud-copilot/iam-simulate/commit/9849f494063cfecae28b1ecf3b8a05538206bb91))

## [0.1.91](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.90...v0.1.91) (2025-11-30)

## [0.1.90](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.89...v0.1.90) (2025-11-23)


### Features

* Support new S3 Bucket ABAC bucket keys ([107fbc6](https://github.com/cloud-copilot/iam-simulate/commit/107fbc6a1099fbc71d750d2028c1ab3ed36a3a25))

## [0.1.89](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.88...v0.1.89) (2025-11-22)

## [0.1.88](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.87...v0.1.88) (2025-11-22)

## [0.1.87](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.86...v0.1.87) (2025-11-15)

## [0.1.86](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.85...v0.1.86) (2025-11-09)


### Bug Fixes

* Remove GuardDog package scan ([9375892](https://github.com/cloud-copilot/iam-simulate/commit/9375892ffeca18bacaa97cd418d5389beb25999f))

## [0.1.85](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.84...v0.1.85) (2025-11-08)

## [0.1.84](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.83...v0.1.84) (2025-11-01)

## [0.1.83](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.82...v0.1.83) (2025-10-25)

## [0.1.82](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.81...v0.1.82) (2025-10-22)


### Bug Fixes

* Fix syntax error in README example ([030d6bb](https://github.com/cloud-copilot/iam-simulate/commit/030d6bbb945d41be2b615d5431cdb3719fb36f91))

## [0.1.81](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.80...v0.1.81) (2025-10-18)

## [0.1.80](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.79...v0.1.80) (2025-10-17)


### Bug Fixes

* Add missing property to example docs ([a965682](https://github.com/cloud-copilot/iam-simulate/commit/a965682082b01b98050b8f0ba838f1d48661c327))

## [0.1.79](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.78...v0.1.79) (2025-10-11)

## [0.1.78](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.77...v0.1.78) (2025-10-11)

## [0.1.77](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.76...v0.1.77) (2025-10-04)

## [0.1.76](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.75...v0.1.76) (2025-09-28)

## [0.1.75](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.74...v0.1.75) (2025-09-20)

## [0.1.74](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.73...v0.1.74) (2025-09-15)

## [0.1.73](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.72...v0.1.73) (2025-09-07)

## [0.1.72](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.71...v0.1.72) (2025-08-30)


### Bug Fixes

* Refactor global keys to pull from iam-data ([03ab4ea](https://github.com/cloud-copilot/iam-simulate/commit/03ab4ea54909a68a5f87e4c1f7d72596a9565075))

## [0.1.71](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.70...v0.1.71) (2025-08-29)


### Features

* Upgrade iam-data to new minor version ([34a3212](https://github.com/cloud-copilot/iam-simulate/commit/34a3212125f66fa5c07bea57d058bb86fcd64bbd))

## [0.1.70](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.69...v0.1.70) (2025-08-29)


### Bug Fixes

* Remove code for hard coded partitions ([7d774a5](https://github.com/cloud-copilot/iam-simulate/commit/7d774a5380093feb6b59b11a5a481d35a5818aea))

## [0.1.69](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.68...v0.1.69) (2025-08-29)

## [0.1.68](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.67...v0.1.68) (2025-08-26)


### Bug Fixes

* Fix using condition keys without a service or 'aws' prefix. ([aecef85](https://github.com/cloud-copilot/iam-simulate/commit/aecef8518191bf5077d8d9a12937f80262b8b844))

## [0.1.67](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.66...v0.1.67) (2025-08-25)


### Features

* Upgrade iam-data ([1a84ca6](https://github.com/cloud-copilot/iam-simulate/commit/1a84ca63b0b777b34fb50456aa3996fac1bc0ba8))

## [0.1.66](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.65...v0.1.66) (2025-08-25)


### Features

* Upgrade iam-data ([64881af](https://github.com/cloud-copilot/iam-simulate/commit/64881afba5b0058c42e0f0aec32698843dc665eb))

## [0.1.65](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.64...v0.1.65) (2025-08-23)

## [0.1.64](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.63...v0.1.64) (2025-08-16)

## [0.1.63](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.62...v0.1.63) (2025-08-09)

## [0.1.62](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.61...v0.1.62) (2025-08-03)

## [0.1.61](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.60...v0.1.61) (2025-07-26)

## [0.1.60](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.59...v0.1.60) (2025-07-19)

## [0.1.59](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.58...v0.1.59) (2025-07-12)

## [0.1.58](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.57...v0.1.58) (2025-07-08)

## [0.1.57](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.56...v0.1.57) (2025-07-01)

## [0.1.56](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.55...v0.1.56) (2025-07-01)

## [0.1.55](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.54...v0.1.55) (2025-07-01)


### Features

* Support evaluating VPC endpoint policies ([98cc9cd](https://github.com/cloud-copilot/iam-simulate/commit/98cc9cdc20c81b95d55a405a33fff168c89ed0cd))

## [0.1.54](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.53...v0.1.54) (2025-06-29)


### Features

* Add policy id to analyses ([68dc2d4](https://github.com/cloud-copilot/iam-simulate/commit/68dc2d4f63543a1e0301ffc62db4c82fecf42cc2))

## [0.1.53](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.52...v0.1.53) (2025-06-28)


### Features

* Indicate of role session name in a deny statement could be ignored ([df3537e](https://github.com/cloud-copilot/iam-simulate/commit/df3537e5607627b5abacc0a9868e79de21f7dbb9))

## [0.1.52](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.51...v0.1.52) (2025-06-22)


### Bug Fixes

* Only show ignored conditions if they are consequential to the simulation ([4c4ce06](https://github.com/cloud-copilot/iam-simulate/commit/4c4ce0644e83e9ebc17c62a5c5320be1815f56af))

## [0.1.51](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.50...v0.1.51) (2025-06-21)

## [0.1.50](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.49...v0.1.50) (2025-06-21)


### Bug Fixes

* Fix handling of IPs without IP Mask for IpAddress and NotIpAddress ([80c3ac1](https://github.com/cloud-copilot/iam-simulate/commit/80c3ac102445da62194ee345a5fdd9c0f04b9a14))


### Features

* Add new discovery mode to simulator ([9c1f67f](https://github.com/cloud-copilot/iam-simulate/commit/9c1f67f90096d304b93156cf10e7a4f9c8de6c4c))

## [0.1.49](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.48...v0.1.49) (2025-06-21)

## [0.1.48](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.47...v0.1.48) (2025-06-20)


### Bug Fixes

* When a condition set operator is used on a context key that has a single value, treat it like a multi value context key. ([d871729](https://github.com/cloud-copilot/iam-simulate/commit/d871729de5505a575a841befc567b5788ce5a25f))

## [0.1.47](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.46...v0.1.47) (2025-06-17)

## [0.1.46](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.45...v0.1.46) (2025-06-14)


### Features

* Deny change actions to AWS managed policies ([b8d74fb](https://github.com/cloud-copilot/iam-simulate/commit/b8d74fb2ec8a24a9f98f9aad3bbce2d5b2bfc3ee))
* Implicitly deny modification of aws reserved roles ([ae280b9](https://github.com/cloud-copilot/iam-simulate/commit/ae280b9a0ed53b2de8fdcf78cf90e4e09a2e9177))

## [0.1.45](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.44...v0.1.45) (2025-06-08)

## [0.1.44](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.43...v0.1.44) (2025-05-31)

## [0.1.43](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.42...v0.1.43) (2025-05-27)

## [0.1.42](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.41...v0.1.42) (2025-05-26)


### Features

* Properly support service principals in resource policies ([02164b9](https://github.com/cloud-copilot/iam-simulate/commit/02164b988a68070da7d4006de8e7c3e8a5977446))
* sts:GetCallerIdentity is always allowed ([be26ed8](https://github.com/cloud-copilot/iam-simulate/commit/be26ed88e51da293e44e2dac721531bbdae6a0b8))

## [0.1.41](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.40...v0.1.41) (2025-05-26)

## [0.1.40](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.39...v0.1.40) (2025-05-25)


### Bug Fixes

* Ignore an empty array of permission boundaries. ([02e557c](https://github.com/cloud-copilot/iam-simulate/commit/02e557cc16b431004e07767d85fc2e18aef423bc))

## [0.1.39](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.38...v0.1.39) (2025-05-25)


### Bug Fixes

* Remove bad node:test import ([7195ffc](https://github.com/cloud-copilot/iam-simulate/commit/7195ffc653ad6bdcd407fa1a44514479fae5404a))

## [0.1.38](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.37...v0.1.38) (2025-05-25)


### Features

* Refactor to use iam-utils package ([71ca650](https://github.com/cloud-copilot/iam-simulate/commit/71ca6500c48d655662ae5cb3700fde532be5faa2))

## [0.1.37](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.36...v0.1.37) (2025-05-24)

## [0.1.36](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.35...v0.1.36) (2025-05-24)

## [0.1.35](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.34...v0.1.35) (2025-05-17)

## [0.1.34](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.33...v0.1.34) (2025-05-10)

## [0.1.33](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.32...v0.1.33) (2025-05-04)

## [0.1.32](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.31...v0.1.32) (2025-04-26)

## [0.1.31](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.30...v0.1.31) (2025-04-19)

## [0.1.30](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.29...v0.1.30) (2025-04-12)

## [0.1.29](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.28...v0.1.29) (2025-04-05)

## [0.1.28](https://github.com/cloud-copilot/iam-simulate/compare/v0.1.27...v0.1.28) (2025-03-01)

# 1.0.0 (2025-02-16)
