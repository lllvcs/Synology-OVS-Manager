#!/bin/bash
# 一键构建 Synology DSM 7 .spk 安装包脚本 (跨 macOS / Linux 兼容，自动读取 spk/INFO 版本)
set -euo pipefail

export COPYFILE_DISABLE=1

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="${ROOT_DIR}/.build_spk"
DIST_DIR="${ROOT_DIR}/dist"

PKG_VER="$(awk -F'"' '/^version=/{print $2; exit}' "${ROOT_DIR}/spk/INFO" | cut -d'-' -f1)"
PKG_ARCH="$(awk -F'"' '/^arch=/{print $2; exit}' "${ROOT_DIR}/spk/INFO")"
SPK_NAME="ovs_manager-${PKG_VER:-2.1.1}-${PKG_ARCH:-noarch}.spk"

# 检测 tar 是否支持 --no-xattrs（兼容 macOS BSD tar 与 Linux GNU tar，且兼容 Bash 3.2 set -u）
TAR_NO_XATTRS=""
if tar --help 2>&1 | grep -q -- '--no-xattrs'; then
  TAR_NO_XATTRS="--no-xattrs"
fi

rm -rf "$BUILD_DIR" "${DIST_DIR}/"*.spk
mkdir -p "$BUILD_DIR/pkg_stage" "$DIST_DIR"

echo "[1/3] 打包 package.tgz ..."
chmod +x "${ROOT_DIR}/package/bin/"*.py "${ROOT_DIR}/package/bin/"*.sh
chmod +x "${ROOT_DIR}/package/ui/"*.cgi

# 先过滤测试与缓存文件再打包，同时保证 extractsize 精确统计实际安装体积
tar -C "${ROOT_DIR}/package" ${TAR_NO_XATTRS} \
  --exclude='tests' --exclude='__pycache__' --exclude='*.pyc' --exclude='.DS_Store' \
  -cf - . | tar -C "${BUILD_DIR}/pkg_stage" -xf -

tar -C "${BUILD_DIR}/pkg_stage" ${TAR_NO_XATTRS} -czf "${BUILD_DIR}/package.tgz" .

echo "[2/3] 组装 SPK 根目录文件 ..."
cp -a "${ROOT_DIR}/spk/." "${BUILD_DIR}/"
chmod +x "${BUILD_DIR}/scripts/"*

# 计算 extractsize (KB) 并跨平台安全写入 INFO（不依赖 GNU sed -i）
EXTRACT_KB=$(du -sk "${BUILD_DIR}/pkg_stage" | awk '{print $1}')
grep -v '^extractsize=' "${BUILD_DIR}/INFO" > "${BUILD_DIR}/INFO.tmp" || true
echo "extractsize=\"${EXTRACT_KB}\"" >> "${BUILD_DIR}/INFO.tmp"
mv "${BUILD_DIR}/INFO.tmp" "${BUILD_DIR}/INFO"

echo "[3/3] 生成 ${DIST_DIR}/${SPK_NAME} ..."
tar -C "${BUILD_DIR}" ${TAR_NO_XATTRS} -cf "${DIST_DIR}/${SPK_NAME}" \
  INFO LICENSE PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG conf scripts package.tgz

rm -rf "$BUILD_DIR"
echo "构建完成: ${DIST_DIR}/${SPK_NAME}"
ls -lh "${DIST_DIR}/${SPK_NAME}"
