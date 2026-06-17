//
// Created by Kingsley on 2026/6/17.
//

#ifndef BUILTIN_KEYS_H
#define BUILTIN_KEYS_H
// ============================================================
// 内置硬编码 RSA-4096 密钥对（由 tools/keygen.cpp 生成）
// 运行 keygen 工具生成真实密钥，替换下面的占位符
// ============================================================
static const char* BUILTIN_PUBLIC_KEY =
    "-----BEGIN PUBLIC KEY-----\n"
"MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAz5k33OhTERRMP764NNVj\n"
"nLGIf4WxUjOywGJkSP4QlN5R7yTgv8GF3VosCSJ2mSCtnGRP5GGR6dN+Tzbsa7En\n"
"IvcnDehR5wHb8xdC/EltQTzTJl7rAw48pP4JigwFZMm+TQS9JU6/I1m5v9mwwjW5\n"
"FMdhMkSGmFa9PzCcon1Zp8z1gBW6VM06AcKncVxfX1nsVu61pWXqklKQqmHE9XNm\n"
"a9KaZF3lhnX/rABiuZvNj3tHsX9FsR9faoJu4pGmr4qbbo5He8YOVGvUvzrFJOJK\n"
"dagkR+TBx4f30OgEBvXXdeDXaCdkxAmqIn/D9zSmDsFUne1YNY/1M/twqeeYjsGU\n"
"izyKDu/FBTbKEdSbZIY5l03E/qrdoQehZNSuzfBtmgMuTDRCh1zMGeoNsCrgMLiF\n"
"iUaOm4IJ7spLrQTDveapoTN4kTLTRv0QokerVKTr+/DefWklPdgebmHK2+835/RG\n"
"2ot5XeTJLCWy81K7MVYJ77fkmnXqHlNlg8tUY3W8fsGcViGFfoS+g0Ru6NDQbPJO\n"
"NT81mUoQuwSzWvnS43fJcUFRh7k/EP0w4MuLn4Avda6jvkEn70DcEajyoCnkO8mF\n"
"CwUV5lqExbksRWcI/RRTL9IbtWEtUHHtULBmtkbnUTD0CDtrGMK+TW8+q/IdRzdx\n"
"uLxbiK9H/IrZl0QPhFV4+40CAwEAAQ==\n"
    "-----END PUBLIC KEY-----\n";

static const char* BUILTIN_PRIVATE_KEY =
    "-----BEGIN PRIVATE KEY-----\n"
    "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\n"
    "ilka22CHd3dTs3JBtMFuHGcPTCYxb34=\n"
    "-----END PRIVATE KEY-----\n";
#endif //BUILTIN_KEYS_H
