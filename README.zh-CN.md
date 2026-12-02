# B(l)utter

[English](README.md) | 简体中文

通过编译 Dart AOT 运行时实现的 Flutter 移动应用逆向工程工具

目前仅支持 Android 的 libapp.so（仅 arm64）。
且仅支持较新的 Dart 版本。

高优先级的待实现功能请见 [TODO](#todo)


## 环境搭建
本应用使用 C++20 Formatting 库，需要很新的 C++ 编译器（g++>=13 或 Clang>=16）。

推荐使用 Linux（仅在 Debian sid/trixie 上测试过），因为环境搭建最简单。

### Debian Unstable (gcc 13)
**_注意：_**
只使用其官方主仓库提供 gcc>=13 的 Debian/Ubuntu 版本。
移植到旧版 Debian/Ubuntu 的 gcc 无法工作。

- 安装构建工具和依赖
```
apt install python3-pyelftools python3-requests git cmake ninja-build \
    build-essential pkg-config libicu-dev libcapstone-dev
```

### Windows
- 安装 git 和 python 3
- 安装最新版 Visual Studio，勾选 "Desktop development with C++" 和 "C++ CMake tools"
- 安装所需的库（libcapstone 和 libicu4c）
```
python scripts\init_env_win.py
```
- 打开 "x64 Native Tools Command Prompt"

### macOS Sequoia
- 安装 XCode
- 安装所需工具
```
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

### macOS Ventura 和 Sonoma (clang 16)
- 安装 XCode
- 安装 clang 16 及所需工具
```
brew install llvm@16 cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## 使用方法
从 apk 文件中解压出 "lib" 目录
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir
```
blutter.py 会自动从 flutter engine 中检测 Dart 版本，并调用对应版本的 blutter 可执行文件从 libapp.so 中提取信息。

如果所需 Dart 版本的 blutter 可执行文件不存在，脚本会自动检出 Dart 源码并编译。

## 更新
可以先 ```git pull``` 更新代码，再用 ```--rebuild``` 参数强制重新编译可执行文件
```
python3 blutter.py path/to/app/lib/arm64-v8a out_dir --rebuild
```

## 通过 GitHub Actions 构建
仓库提供了 GitHub Actions 工作流（Windows），位于 `.github/workflows/build.yml`。

在 "Actions" 页面 -> "Build Blutter" -> "Run workflow" 手动触发，
可指定 Dart 版本、目标 OS/架构以及可选的 snapshot hash 作为输入。
工作流会拉取并编译 Dart VM 静态库，然后编译 blutter 可执行文件，
并将整个 ```bin/``` 目录作为 ```blutter-windows``` 产物上传。
下载产物并解压到本地代码库的 ```bin/``` 目录后，
即可照常运行 blutter.py（注意让 ```capstone.dll``` 和 ```icu*.dll``` 与 exe 保持在同一目录）。

某个 Dart 版本的首次构建耗时较长（需要编译 Dart VM）。
相同参数的后续构建会复用缓存的 Dart VM 库，
只重新编译 blutter 可执行文件本身。

## 输出文件
- **asm/\*** 带符号的 libapp 汇编代码
- **blutter_frida.js** 针对目标应用的 frida 脚本模板
- **objs.txt** Object Pool 中所有对象的完整（嵌套）转储
- **pp.txt** Object Pool 中的所有 Dart 对象
- **addNames.py** + **ida_dart_struct.h** IDA 脚本，用于导入恢复出的类/函数名以及 Dart Thread/ObjectPool 结构体。在 IDA 中通过 `File -> Script file...` 运行 `addNames.py`（两个文件需放在同一目录）。兼容 IDA 7.5 至 9.5，不再依赖已移除的 `ida_struct` 模块。


## 目录说明
- **bin** 存放各 Dart 版本的 blutter 可执行文件，命名格式为 "blutter_dartvm\<ver\>\_\<os\>\_\<arch\>"
- **blutter** 源代码目录。需要链接 Dart VM 库进行构建
- **build** 构建工程目录，构建完成后可删除
- **dartsdk** Dart 运行时源码检出目录，构建完成后可删除
- **external** 仅 Windows 使用的第三方库
- **packages** Dart 运行时静态库
- **scripts** 用于获取/构建 Dart 的 python 脚本


## 生成 Visual Studio 解决方案用于开发
我在 Windows 上使用 Visual Studio 开发 Blutter。```--vs-sln``` 参数可用于生成 Visual Studio 解决方案。
```
python blutter.py path\to\lib\arm64-v8a build\vs --vs-sln
```

## TODO
- 更多代码分析
  - 函数参数和返回类型
  - 针对常见代码模式的伪代码
- 生成更好的 Frida 脚本
  - 更多内部类
  - 对象修改
- 混淆应用（仍缺少大量函数）
- 读取 iOS 二进制
- 直接输入 apk 或 ipa
