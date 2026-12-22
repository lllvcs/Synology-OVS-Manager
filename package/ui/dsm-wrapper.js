/* Synology DSM 7 Native Desktop AppInstance & AppWindow Wrapper */
Ext.ns("SYNOCOMMUNITY.OVSManager");

Ext.define("SYNOCOMMUNITY.OVSManager.AppInstance", {
  extend: "SYNO.SDS.AppInstance",
  appWindowName: "SYNOCOMMUNITY.OVSManager.AppWindow",
  constructor: function () {
    this.callParent(arguments);
  }
});

Ext.define("SYNOCOMMUNITY.OVSManager.AppWindow", {
  extend: "SYNO.SDS.AppWindow",
  constructor: function (config) {
    var token = "";
    try {
      if (window.SYNO && SYNO.SDS && SYNO.SDS.Session && SYNO.SDS.Session.SynoToken) {
        token = SYNO.SDS.Session.SynoToken;
      }
    } catch (e) {}

    var iframeSrc = "/webman/3rdparty/ovs_manager/index.cgi" +
      (token ? ("?SynoToken=" + encodeURIComponent(token)) : "");

    var appConfig = Ext.apply({
      resizable: true,
      maximizable: true,
      minimizable: true,
      width: 1120,
      height: 720,
      minWidth: 820,
      minHeight: 520,
      layout: "fit",
      border: false,
      title: "OVS 管理器",
      items: [{
        xtype: "box",
        itemId: "appframe",
        autoEl: {
          tag: "iframe",
          src: iframeSrc,
          frameborder: "0",
          style: "width:100%; height:100%; border:none; display:block; background:transparent;"
        }
      }]
    }, config);

    this.callParent([appConfig]);
  },
  onOpen: function (config) {
    this.callParent([config]);
  },
  onRequest: function (config) {
    this.onOpen(config);
  }
});
