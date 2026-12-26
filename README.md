# MCAutoPatch
## 错误处理

- 版本/分享链接/Release 接口校验返回数据；超时、连接中断及可恢复 HTTP 错误有限重试。
- 下载先写入 `.part` 并校验大小；APK 继续验证 ZIP 格式，SO 缓存完整下载后才替换。
- 无效状态文件、缺失构建工具及签名/构建失败均返回非零退出码，GitHub Actions 中显示错误标注。
- 部分架构构建失败时保留本地产物用于排查，不写发布输出或推进版本状态；下一次构建会重试。
- 签名命令及 Secret 上传失败的错误日志不会输出完整命令行或 Secret 值。

## 测试

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

测试使用模拟网络、工具和构建产物，不需要下载实际 APK、配置签名证书或访问 GitHub Secret。
