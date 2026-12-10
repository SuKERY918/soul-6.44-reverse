# 夹具：合法锚点

- `com/example/Foo.java:4` 全路径 + 行号
- `Foo.java:8` 只写类名（全树唯一）
- `com/example/Foo:4` 无 `.java` 的包路径形式
- 路径 `com/example/Foo.java` 之后的简写 `:6` 落到同一类
- 映射行 `Foo:8`→`Foo.sig(` 目标行确含该调用
- 旧值 `com/example/Foo.java:99` 不应计入异常
- 文档互引 `docs/01-good.md:3` 不是源码锚点
- `com/example/Foo.java` 共 25 行
