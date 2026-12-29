// Как у настоящего: рамка, в которой браузер выполняет Python, собирается из двух скриптов.
const code = String.raw`
(function () {
	self.addEventListener('message', function () { return self.__PYODIDE_INDEX_URL__; });
})();
`;
