EAPI=8
SLOT="0"
KEYWORDS="amd64"
IUSE="doc"
SRC_URI="https://a.example/alpha-1.0.tar.gz https://b.example/alpha-1.0.tar.gz doc? ( https://a.example/alpha-doc-1.0.tar.gz ) https://a.example/get?id=7 -> alpha-data-1.0.bin https://a.example/common-1.tar.gz"
RDEPEND="app-misc/beta app-misc/gamma app-misc/live"
